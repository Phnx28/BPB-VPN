import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';

import '../../models/settings.dart';
import '../../version.dart';
import '../mitm_ca.dart';
import '../my_ip.dart';
import '../scanner_channel.dart';
import '../vpn_channel.dart';
import 'desktop_apps.dart';
import 'desktop_channel.dart';
import 'linux_session.dart';
import 'system_proxy.dart';

/// The Linux implementation of the app's core bridge: bpb-session over a Unix socket,
/// plus the desktop integrations Flutter owns (file dialogs, URLs, notifications,
/// installed apps, system proxy).
class LinuxBridge implements VpnBackend, ScannerBackend {
  LinuxBridge({LinuxSession? session, SystemProxy? proxy})
    : session = session ?? LinuxSession(),
      proxy = proxy ?? SystemProxy() {
    _stateSubscription = this.session.events.listen(_onEvent);
  }

  final LinuxSession session;
  final SystemProxy proxy;
  final _states = StreamController<VpnStateEvent>.broadcast();
  final _scannerEvents = StreamController<ScannerEvent>.broadcast();
  late final StreamSubscription<Map<String, dynamic>> _stateSubscription;
  VpnStatus? _lastStatus;

  /// Whether the system proxy should be on for the current connection. Starts are
  /// the only writer; state events apply it, so a reconnect cannot restore the
  /// proxy after the new connection enabled it.
  bool _proxyWanted = false;
  Future<void> _proxyWork = Future.value();

  @override
  Stream<VpnStateEvent> get states => _states.stream;

  @override
  Stream<ScannerEvent> get events => _scannerEvents.stream;

  @override
  Future<bool> get supportsAppendHttpProxy => Future.value(true);

  void _onEvent(Map<String, dynamic> message) {
    switch (message['event']) {
      case 'state':
        _onState(message['data']);
      case 'scanner':
        _onScanner(message['data']);
    }
  }

  void _onState(Object? data) {
    if (data is! Map) return;
    final map = Map<String, dynamic>.from(data);
    final status =
        VpnStatus.values.asNameMap()['${map['state']}'] ??
        VpnStatus.disconnected;
    final at = (map['connectedAt'] as num?)?.toInt() ?? 0;
    final error = map['error'] as String?;
    _states.add(
      VpnStateEvent(
        status,
        error,
        at > 0 ? DateTime.fromMillisecondsSinceEpoch(at) : null,
        map['detail'] as String?,
        dnsWarning: map['dnsWarning'] as String?,
      ),
    );

    final previous = _lastStatus;
    _lastStatus = status;
    if (previous == status) return;
    if (status == VpnStatus.connected) {
      _scheduleProxy();
      unawaited(_notify('BPB connected'));
    } else if (status == VpnStatus.disconnected &&
        previous != null &&
        previous != VpnStatus.disconnected) {
      _proxyWanted = false;
      _scheduleProxy();
      unawaited(
        _notify(
          'BPB disconnected',
          error == null || error.isEmpty ? null : error,
        ),
      );
    }
  }

  void _scheduleProxy() {
    _proxyWork = _proxyWork.then((_) async {
      try {
        if (_proxyWanted) {
          await proxy.enable();
        } else {
          await proxy.restore();
        }
      } catch (_) {
        // gsettings may be missing (KDE) or fail: the setting is best effort.
      }
    });
  }

  Future<Object?> _request(
    String method, [
    Map<String, dynamic>? args,
    Duration? timeout,
  ]) async {
    // Utility and setup operations must work before the first connection.
    await session.ensureStarted();
    return session.request(method, args, timeout);
  }

  void _onScanner(Object? data) {
    final Map<String, dynamic> map;
    try {
      if (data is String) {
        map = Map<String, dynamic>.from(jsonDecode(data) as Map);
      } else if (data is Map) {
        map = Map<String, dynamic>.from(data);
      } else {
        return;
      }
    } on FormatException {
      return;
    }
    _scannerEvents.add(ScannerEvent.fromJson(map));
  }

  Future<void> _notify(String title, [String? body]) async {
    try {
      await DesktopChannel.notify(title: title, body: body);
    } catch (_) {
      // No desktop notification service: the window already shows the state.
    }
  }

  @override
  Future<bool> prepare({bool vpn = true}) async {
    // No separate permission step on Linux: the session starts lazily where it is
    // used, and VPN mode asks polkit inside start(). Starting it here leaves an
    // idle privileged session when config building fails before start().
    return true;
  }

  @override
  Future<void> start({
    required Map<String, dynamic> config,
    required String remark,
    required String perAppMode,
    required List<String> apps,
    required int mtu,
    int localProxyPort = DeviceSettings.defaultLocalProxyPort,
    bool appendHttpProxy = false,
    bool proxyOnly = false,
    String? exit,
    bool exitDirect = false,
    String exitRegion = '',
    String? torBridge,
    List<String> torCustomBridges = const [],
    Map<String, dynamic>? psiphonConfig,
    String? sshConfig,
    bool browserDialer = false,
    bool verifyConnection = false,
  }) async {
    if (browserDialer) {
      throw StateError('Browser Dialer is not available on Linux yet.');
    }
    _proxyWanted = appendHttpProxy;
    if (!appendHttpProxy) _scheduleProxy();
    try {
      await session.ensureStarted(privileged: !proxyOnly);
      await session.request('start', {
        'config': jsonEncode(config),
        'remark': remark,
        'perAppMode': perAppMode,
        'apps': apps,
        'mtu': mtu,
        'appendHttpProxy': appendHttpProxy,
        'proxyOnly': proxyOnly,
        'exit': exit,
        'exitDirect': exitDirect,
        'exitRegion': exitRegion,
        'torBridge': torBridge,
        'torCustomBridges': torCustomBridges,
        'psiphonConfig': psiphonConfig == null
            ? null
            : jsonEncode(psiphonConfig),
        'sshConfig': sshConfig,
        'browserDialer': browserDialer,
        'verifyConnection': verifyConnection,
      }, const Duration(minutes: 4));
    } catch (_) {
      _proxyWanted = false;
      _scheduleProxy();
      // A rejected start must not leave the just-created session idle.
      await session.stop(keepEvents: true);
      rethrow;
    }
  }

  @override
  Future<void> stop() async {
    _proxyWanted = false;
    // Stops the session too: closing it is also the fallback when its socket died.
    await session.stop(keepEvents: true);
    _scheduleProxy();
    await _proxyWork;
  }

  @override
  Future<({bool ok, double? latency})> checkDns(
    Map<String, dynamic> request,
  ) async {
    final result = await _request('checkDns', {'request': jsonEncode(request)});
    final map = _asMap(result);
    final ok = map['ok'] == true;
    final latency = map['latency'];
    return (ok: ok, latency: ok && latency is num ? latency.toDouble() : null);
  }

  @override
  Future<String> readLog({String log = 'xray'}) async {
    final result = await _request('readLog', {'log': log});
    return result == null ? '' : '$result';
  }

  @override
  Future<Map<String, int>> logSizes() async {
    final map = _asMap(await _request('logSizes'));
    return {
      for (final entry in map.entries)
        if (entry.value is num) entry.key: (entry.value as num).toInt(),
    };
  }

  @override
  Future<void> clearLog() async {
    await _request('clearLog', const {});
  }

  @override
  Future<void> shareFile({
    required String name,
    required String content,
    String title = 'Share',
  }) async {
    // Desktops have no share sheet: saving the file is the useful equivalent.
    final path = await saveFile(name: name, content: content);
    if (path != null) await _notify('Settings saved', path);
  }

  @override
  Future<String?> saveFile({required String name, required String content}) =>
      DesktopChannel.saveFile(
        name: name,
        bytes: Uint8List.fromList(utf8.encode(content)),
        title: 'Save file',
      );

  @override
  Future<({String name, String content})?> pickFile() async {
    final file = await DesktopChannel.pickFile(
      title: 'Open file',
      extensions: const ['json', 'txt', 'conf', 'wg', 'yaml', 'yml'],
    );
    if (file == null) return null;
    if (file.bytes.length > 1 << 20) {
      throw PlatformException(
        code: 'PICK',
        message: 'The file is too large (1 MiB maximum).',
      );
    }
    final String content;
    try {
      content = utf8.decode(file.bytes);
    } on FormatException {
      throw PlatformException(
        code: 'PICK',
        message: 'The file is not UTF-8 text.',
      );
    }
    return (name: file.name, content: content);
  }

  @override
  Future<int> startSetupTor(List<String> bridges) async {
    final result = await _request('startSetupTor', {'bridges': bridges});
    return (result as num?)?.toInt() ?? 0;
  }

  @override
  Future<({int progress, bool running, String? error})> setupTorStatus() async {
    if (!session.isRunning) {
      return (progress: 0, running: false, error: 'bpb-session is not running');
    }
    final map = _asMap(await session.request('setupTorStatus'));
    return (
      progress: (map['progress'] as num?)?.toInt() ?? 0,
      running: map['running'] == true,
      error: map['error'] as String?,
    );
  }

  @override
  Future<void> stopSetupTor() async {
    if (!session.isRunning) return;
    await session.request('stopSetupTor', const {});
  }

  @override
  Future<void> startEchGateway() async {
    await _request('startEchGateway', const {});
  }

  @override
  Future<bool> openUrl(String url) async {
    try {
      return await DesktopChannel.openUrl(url);
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> mitmCaExists() async {
    final result = await _request('mitmCaExists', const {});
    return result == true;
  }

  @override
  Future<void> saveMitmCa(MitmCa ca) async {
    await _request('saveMitmCa', {'cert': ca.cert, 'key': ca.key});
  }

  @override
  Future<String?> installMitmCa() async {
    final result = await _request('installMitmCa', const {});
    return result is String && result.isNotEmpty ? result : null;
  }

  @override
  Future<void> saveGeoAssets(
    Map<String, ({Uint8List data, String sha256})> files,
  ) async {
    await _request('saveGeoAssets', {
      'files': {
        for (final entry in files.entries)
          entry.key: {
            'data': base64Encode(entry.value.data),
            'sha256': entry.value.sha256,
          },
      },
    });
  }

  @override
  Future<({String xray, String psiphon, String tor})> versions() async {
    final map = _asMap(await _request('versions'));
    return (
      xray: '${map['xray'] ?? ''}',
      psiphon: '${map['psiphon'] ?? ''}',
      tor: '${map['tor'] ?? ''}',
    );
  }

  @override
  Future<({String version, List<String> abis})> appInfo() async =>
      (version: appVersion, abis: const <String>[]);

  @override
  Future<int> measureDelay() async {
    if (!session.isRunning) return -1;
    final result = await session.request(
      'measureDelay',
      const {},
      const Duration(seconds: 30),
    );
    return (result as num?)?.toInt() ?? -1;
  }

  @override
  Future<({String ip, String? isp})?> getMyIp(String url) async {
    if (!session.isRunning) return null;
    final result = await session.request('getMyIp', {
      'url': url,
    }, const Duration(seconds: 30));
    if (result == null) return null;
    final map = _asMap(result);
    final ip = '${map['ip'] ?? ''}';
    if (ip.isEmpty) return null;
    final country = '${map['country_code'] ?? ''}';
    final flag = country.isEmpty ? '' : countryFlag(country);
    return (
      ip: flag.isEmpty ? ip : '$flag $ip',
      isp: map['organization_name'] as String?,
    );
  }

  @override
  Future<String> sshHostKey() async {
    final result = await _request('sshHostKey', const {});
    return result == null ? '' : '$result';
  }

  @override
  Future<({int up, int down, int totalUp, int totalDown})> traffic() async {
    if (!session.isRunning) {
      return (up: 0, down: 0, totalUp: 0, totalDown: 0);
    }
    final result = await session.request('trafficStats', const {});
    if (result == null) {
      return (up: 0, down: 0, totalUp: 0, totalDown: 0);
    }
    final map = _asMap(result);
    int read(String a, String b) => ((map[a] ?? map[b]) as num?)?.toInt() ?? 0;
    return (
      up: read('proxyUp', 'up'),
      down: read('proxyDown', 'down'),
      totalUp: read('proxyUpTotal', 'totalUp'),
      totalDown: read('proxyDownTotal', 'totalDown'),
    );
  }

  @override
  Future<List<InstalledApp>> installedApps() async => installedDesktopApps();

  @override
  Future<void> scannerStart(Map<String, dynamic> options) async {
    final error = await _request('scannerStart', {
      'config': jsonEncode(options),
    });
    if (error is String && error.isNotEmpty) throw StateError(error);
  }

  @override
  Future<void> scannerPause() => _scannerControl('scannerPause');

  @override
  Future<void> scannerResume() => _scannerControl('scannerResume');

  @override
  Future<void> scannerStop() => _scannerControl('scannerStop');

  Future<void> _scannerControl(String method) async {
    if (!session.isRunning) return;
    final error = await session.request(method, const {});
    if (error is String && error.isNotEmpty) throw StateError(error);
  }

  static Map<String, dynamic> _asMap(Object? value) {
    if (value is Map) return Map<String, dynamic>.from(value);
    if (value is String && value.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(value);
        if (decoded is Map) return Map<String, dynamic>.from(decoded);
      } on FormatException {
        // Not JSON: the caller reads the fields it has.
      }
    }
    return const {};
  }

  void dispose() {
    _stateSubscription.cancel();
    _states.close();
    _scannerEvents.close();
  }
}
