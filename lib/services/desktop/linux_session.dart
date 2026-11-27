import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'session_channel.dart';

/// Owns one bpb-session process and its Unix socket.
///
/// The binary runs as the desktop user for proxy mode. For VPN mode the root helper
/// (/usr/libexec/bpb-net, installed by the package) launches the fixed root-owned
/// session at /usr/lib/bpb/bpb-session through polkit, because creating a TUN device
/// and changing routes needs root. The session still runs as an unprivileged user.
///
/// A session ends once, whichever comes first: the socket reaches EOF or the child
/// exits. Both paths share [_generation] so a late exit from an old session cannot
/// report a state change for the current one.
class LinuxSession {
  LinuxSession({
    String? binary,
    String? assets,
    String? helper,
    String? pkexec,
    String? runtimeDir,
  }) : _binaryOverride = binary,
       _assetsOverride = assets,
       _helperOverride = helper,
       _pkexecOverride = pkexec,
       _runtimeOverride = runtimeDir;

  final String? _binaryOverride;
  final String? _assetsOverride;
  final String? _helperOverride;
  final String? _pkexecOverride;
  final String? _runtimeOverride;

  SessionChannel? _channel;
  Process? _process;
  Directory? _socketDir;
  Future<void>? _starting;
  bool _privileged = false;
  bool _stopping = false;
  bool _ready = false;
  int? _exitCode;
  int _generation = 0;
  int _endedGeneration = -1;
  final _stderr = <String>[];
  final _events = StreamController<Map<String, dynamic>>.broadcast();

  int? get exitCode => _exitCode;
  bool get isRunning => _channel != null && !_channel!.isClosed;
  String get diagnostics => _stderr.join('\n');

  /// bpb-session's events, already decoded from NDJSON.
  Stream<Map<String, dynamic>> get events => _events.stream;

  Future<void> ensureStarted({bool privileged = false}) {
    if (isRunning && (!privileged || _privileged)) return Future.value();
    if (isRunning) return _restart(privileged: privileged);
    final starting = _starting;
    if (starting != null) {
      return starting.then((_) => ensureStarted(privileged: privileged));
    }
    final future = _start(privileged: privileged);
    _starting = future;
    return future.whenComplete(() => _starting = null);
  }

  Future<void> _restart({required bool privileged}) async {
    await stop(keepEvents: true);
    await ensureStarted(privileged: privileged);
  }

  Future<void> _start({required bool privileged}) async {
    final generation = ++_generation;
    _endedGeneration = -1;
    _exitCode = null;
    _ready = false;
    _stderr.clear();
    _cleanupStaleDirs();
    final binary = _binaryOverride ?? _findBinary();
    if (binary == null) {
      throw const SessionException(
        'bpb-session was not found. Install the BPB package, or set BPB_SESSION.',
      );
    }
    final assets = _assetsOverride ?? _findAssets();
    if (assets == null) {
      throw const SessionException(
        'The BPB runtime assets were not found. Install the BPB package, or set BPB_ASSETS.',
      );
    }
    // Overrides still have to point at a real file: the helper and polkit are
    // checked before a socket directory is made.
    final helper =
        _existingCredential(_helperOverride) ??
        _existing('/usr/libexec/bpb-net');
    final pkexec =
        _existingCredential(_pkexecOverride) ?? _existing('/usr/bin/pkexec');
    if (privileged) {
      if (helper == null) {
        throw const SessionException(
          'VPN mode needs the bpb-net helper. Install the BPB package.',
        );
      }
      if (pkexec == null) {
        throw const SessionException(
          'VPN mode needs polkit (pkexec). Install polkit or policykit-1.',
        );
      }
    }
    final useHelper = privileged;

    final dir = _privateSocketDir();
    final socketPath = '${dir.path}/session.sock';
    final args = ['--socket', socketPath, '--assets', assets];

    final Process process;
    try {
      // Use the resolved path: it was checked above, but the child would otherwise
      // come from PATH, which a desktop session may not have.
      process = useHelper
          ? await Process.start(pkexec!, [helper!, ...args])
          : await Process.start(binary, args);
    } on ProcessException catch (e) {
      await _cleanupDir(dir);
      throw SessionException('Cannot start bpb-session: ${e.message}');
    } on FileSystemException catch (e) {
      await _cleanupDir(dir);
      throw SessionException('Cannot start bpb-session: ${e.message}');
    }
    _process = process;
    _privileged = useHelper;
    _stopping = false;
    _socketDir = dir;
    _collect(process.stdout);
    _collect(process.stderr);
    unawaited(
      process.exitCode.then((code) {
        if (generation != _generation) return;
        _exitCode = code;
        unawaited(
          _sessionEnded(generation, 'bpb-session stopped (exit code $code)'),
        );
      }),
    );

    final Socket socket;
    try {
      socket = await _waitForSocket(socketPath, generation);
    } catch (e) {
      await _terminate(process);
      // A concurrent restart may already own _process; only clear our own.
      if (identical(_process, process)) _process = null;
      await _cleanupDir(dir);
      rethrow;
    }
    if (generation != _generation) {
      // A stop or restart raced this startup; do not keep the orphan.
      socket.destroy();
      await _terminate(process);
      await _cleanupDir(dir);
      throw const SessionException('bpb-session start was cancelled.');
    }
    final channel = SessionChannel(socket);
    _channel = channel;
    _ready = true;
    channel.events.listen(
      (event) {
        if (!_events.isClosed) _events.add(event);
      },
      onDone: () => unawaited(
        _sessionEnded(generation, 'bpb-session stopped unexpectedly'),
      ),
      onError: (_) => unawaited(
        _sessionEnded(generation, 'bpb-session stopped unexpectedly'),
      ),
    );
  }

  /// Reports the end of [generation] once, whether the socket closed or the child exited.
  ///
  /// A session that never opened its socket is a failed launch, not an event: the
  /// caller gets the exception from [_start].
  Future<void> _sessionEnded(int generation, String message) async {
    if (generation != _generation || _endedGeneration == generation) return;
    if (_stopping || !_ready) return;
    _endedGeneration = generation;
    _ready = false;
    final channel = _channel;
    _channel = null;
    final process = _process;
    _process = null;
    final dir = _socketDir;
    _socketDir = null;
    _privileged = false;
    _emitStopped(message);
    if (channel != null) unawaited(channel.close());
    // The socket can close while the child still lives: reap it, then its private dir.
    if (process != null) await _terminate(process);
    if (dir != null) await _cleanupDir(dir);
  }

  Future<Socket> _waitForSocket(String path, int generation) async {
    final seconds = _privileged ? 120 : 20;
    final deadline = DateTime.now().add(Duration(seconds: seconds));
    final address = InternetAddress(path, type: InternetAddressType.unix);
    while (DateTime.now().isBefore(deadline)) {
      // stop()/restart cancels this launch; do not wait out the whole timeout.
      if (generation != _generation || _stopping) {
        throw const SessionException('bpb-session start was cancelled.');
      }
      final code = _exitCode;
      if (code != null) {
        throw SessionException(_launchError(code));
      }
      try {
        return await Socket.connect(
          address,
          0,
          timeout: const Duration(milliseconds: 300),
        );
      } on SocketException {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
    }
    throw SessionException(
      'bpb-session did not open its socket within $seconds seconds.${_detail()}',
    );
  }

  String _launchError(int code) {
    if (code == 126 || code == 127) {
      return 'Authorization was cancelled or polkit is not available.'
          '${_detail()}';
    }
    return 'bpb-session exited before opening its socket (exit code $code).'
        '${_detail()}';
  }

  String _detail() {
    final lines = _stderr.where((l) => l.trim().isNotEmpty).toList();
    if (lines.isEmpty) return '';
    final tail = lines.length > 6 ? lines.sublist(lines.length - 6) : lines;
    return '\n${tail.join('\n')}';
  }

  void _collect(Stream<List<int>> stream) {
    stream
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          if (line.trim().isEmpty) return;
          _stderr.add(line);
          if (_stderr.length > 50) _stderr.removeAt(0);
        }, onError: (_) {});
  }

  void _emitStopped(String message) {
    if (_events.isClosed) return;
    _events.add({
      'event': 'state',
      'data': {'state': 'disconnected', 'error': message, 'connectedAt': 0},
    });
  }

  Future<Object?> request(
    String method, [
    Map<String, dynamic>? args,
    Duration? timeout,
  ]) {
    final channel = _channel;
    if (channel == null || channel.isClosed) {
      return Future.error(
        SessionException('bpb-session is not running.${_detail()}'),
      );
    }
    return channel.request(method, args, timeout);
  }

  /// Sends `stop` when it can, then closes the socket and the process.
  Future<void> stop({bool keepEvents = false}) async {
    _stopping = true;
    _generation++;
    _ready = false;
    final channel = _channel;
    _channel = null;
    if (channel != null && !channel.isClosed) {
      try {
        await channel.request('stop', const {}, const Duration(seconds: 5));
      } catch (_) {
        // It may have stopped already; closing the socket below is what matters.
      }
      await channel.close();
    }
    final process = _process;
    _process = null;
    if (process != null) await _terminate(process);
    _privileged = false;
    _exitCode = null;
    final dir = _socketDir;
    _socketDir = null;
    if (dir != null) await _cleanupDir(dir);
    if (!keepEvents && !_events.isClosed) {
      // App shutdown: nothing listens any more.
      await _events.close();
    }
  }

  Future<void> _terminate(Process process) async {
    try {
      process.kill(ProcessSignal.sigterm);
      await process.exitCode.timeout(const Duration(seconds: 3));
    } catch (_) {
      try {
        process.kill(ProcessSignal.sigkill);
      } catch (_) {
        // It already exited.
      }
    }
  }

  Directory _privateSocketDir() {
    Directory dir;
    final runtime = _runtimeOverride ?? Platform.environment['XDG_RUNTIME_DIR'];
    if (runtime != null && runtime.isNotEmpty) {
      dir = Directory('$runtime/bpb');
      try {
        dir.createSync(recursive: true);
        // The process id makes a crashed run's directory recognisably stale.
        dir = dir.createTempSync('run-$pid-');
      } catch (_) {
        dir = Directory.systemTemp.createTempSync('bpb-$pid-');
      }
    } else {
      dir = Directory.systemTemp.createTempSync('bpb-$pid-');
    }
    // The polkit helper accepts only a 0700 directory. 0x3f is group+other rwx;
    // owner permissions do not matter for that check.
    if (dir.statSync().mode & 0x3f != 0) {
      final chmod = Process.runSync('chmod', ['700', dir.path]);
      if (chmod.exitCode != 0) {
        try {
          dir.deleteSync(recursive: true);
        } catch (_) {
          // Nothing more to do about it.
        }
        throw const SessionException(
          'Cannot make the session socket directory private.',
        );
      }
    }
    return dir;
  }

  /// Removes this app's private socket directories under `$XDG_RUNTIME_DIR/bpb`
  /// whose process is gone. Only directories in that dedicated, user-owned tree
  /// are touched, and only when the pid in the name no longer exists, so a second
  /// instance's live socket is never unlinked.
  void _cleanupStaleDirs() {
    final runtime = _runtimeOverride ?? Platform.environment['XDG_RUNTIME_DIR'];
    if (runtime == null || runtime.isEmpty) return;
    final parent = Directory('$runtime/bpb');
    try {
      if (!parent.existsSync()) return;
      final re = RegExp(r'^run-(\d+)-');
      for (final entity in parent.listSync(followLinks: false)) {
        if (entity is! Directory) continue;
        final name = entity.path.split(Platform.pathSeparator).last;
        final pid = int.tryParse(re.firstMatch(name)?.group(1) ?? '');
        if (pid == null || Directory('/proc/$pid').existsSync()) continue;
        try {
          entity.deleteSync(recursive: true);
        } catch (_) {
          // A directory still in use: leave it.
        }
      }
    } catch (_) {
      // An unreadable or missing runtime dir is not a reason to block starting.
    }
  }

  Future<void> _cleanupDir(Directory dir) async {
    try {
      if (dir.existsSync()) await dir.delete(recursive: true);
    } catch (_) {
      // A stale private directory is harmless; the next launch sweeps it.
    }
  }

  static String? _findBinary() {
    final fromEnv = Platform.environment['BPB_SESSION'];
    if (fromEnv != null && fromEnv.isNotEmpty) {
      return File(fromEnv).existsSync() ? fromEnv : null;
    }
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    for (final path in ['$exeDir/bpb-session', '/usr/lib/bpb/bpb-session']) {
      if (File(path).existsSync()) return path;
    }
    return null;
  }

  static String? _findAssets() {
    final fromEnv = Platform.environment['BPB_ASSETS'];
    if (fromEnv != null && fromEnv.isNotEmpty) {
      return Directory(fromEnv).existsSync() ? fromEnv : null;
    }
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    for (final path in [
      '$exeDir/data/bpb',
      '/usr/lib/bpb/data/bpb',
      '/usr/share/bpb',
    ]) {
      if (Directory(path).existsSync()) return path;
    }
    return null;
  }

  static String? _existing(String path) =>
      File(path).existsSync() ? path : null;

  static String? _existingCredential(String? path) =>
      path == null || path.isEmpty ? null : _existing(path);
}
