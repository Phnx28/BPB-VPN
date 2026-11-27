// Exercises the real LinuxSession adapter against a real bpb-session binary.
//
//   BPB_SESSION=/path/to/bpb-session
//   BPB_ASSETS=/path/to/assets
//   BPB_WORK=/writable/work-directory
//   XDG_RUNTIME_DIR=/writable/private-directory
//   dart run integration/linux/adapter_test.dart
//
// This file imports no Flutter package. Run it with the Dart SDK from the
// pinned Flutter toolchain, on the host or in a disposable container.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bpb/services/desktop/linux_session.dart';

Future<void> main() async {
  final env = Platform.environment;
  final binary = env['BPB_SESSION'];
  final assets = env['BPB_ASSETS'];
  final work = env['BPB_WORK'];
  if (binary == null || assets == null || work == null) {
    stderr.writeln('SKIP: set BPB_SESSION, BPB_ASSETS and BPB_WORK');
    exit(2);
  }
  final uid = (Process.runSync('id', ['-u']).stdout as String).trim();
  if (uid == '0') {
    stderr.writeln('FAIL: run this adapter test as an unprivileged user');
    exit(1);
  }
  Directory(work).createSync(recursive: true);

  final tcpServer = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final tcpPort = tcpServer.port;
  tcpServer.listen((client) {
    client.listen((data) => client.add(data), onError: (_) {}, onDone: client.destroy);
  });
  final udpServer = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
  final udpPort = udpServer.port;
  udpServer.listen((event) {
    if (event == RawSocketEvent.read) {
      final d = udpServer.receive();
      if (d != null) udpServer.send(d.data, d.address, d.port);
    }
  });

  final socksPort = await _freePort();
  final session = LinuxSession(
    binary: binary,
    assets: assets,
    helper: '/nonexistent/bpb-net',
    pkexec: '/nonexistent/pkexec',
  );
  final events = <Map<String, dynamic>>[];
  final connected = Completer<Map<String, dynamic>>();
  final subscription = session.events.listen((event) {
    events.add(event);
    final data = event['data'];
    if (event['event'] != 'state' || data is! Map) return;
    if (data['error'] != null && !connected.isCompleted) {
      connected.completeError(StateError('${data['error']}'));
    }
    if (data['state'] == 'connected' && !connected.isCompleted) {
      connected.complete(event);
    }
  });

  try {
    await session.ensureStarted();
    final config = {
      'log': {'loglevel': 'warning'},
      'inbounds': [
        {
          'tag': 'socks-in',
          'listen': '127.0.0.1',
          'port': socksPort,
          'protocol': 'socks',
          'settings': {'auth': 'noauth', 'udp': true},
        },
      ],
      'outbounds': [
        {'tag': 'proxy', 'protocol': 'freedom', 'settings': <String, Object>{}},
      ],
      'stats': <String, Object>{},
    };
    await session.request('start', {
      'config': jsonEncode(config),
      'proxyOnly': true,
      'remark': 'adapter acceptance',
    }, const Duration(seconds: 20));
    final state = await connected.future.timeout(const Duration(seconds: 45));
    final tcpPayload = utf8.encode('adapter-tcp-${DateTime.now().microsecondsSinceEpoch}');
    final tcpEcho = await _tcpThroughSocks(
      socksPort,
      InternetAddress.loopbackIPv4.address,
      tcpPort,
      tcpPayload,
    );
    if (!_sameBytes(tcpEcho, tcpPayload)) {
      throw StateError('TCP through SOCKS returned ${utf8.decode(tcpEcho, allowMalformed: true)}');
    }
    final udpPayload = utf8.encode('adapter-udp-${DateTime.now().microsecondsSinceEpoch}');
    final udpEcho = await _udpThroughSocks(
      socksPort,
      InternetAddress.loopbackIPv4.address,
      udpPort,
      udpPayload,
    );
    if (!_sameBytes(udpEcho, udpPayload)) {
      throw StateError('UDP through SOCKS returned ${utf8.decode(udpEcho, allowMalformed: true)}');
    }
    await session.stop();
    if (session.isRunning) throw StateError('LinuxSession still reports running after stop()');
    if (!await _portClosed(socksPort)) {
      throw StateError('the SOCKS listener still accepts connections after stop()');
    }
    stdout.writeln('ADAPTER_PASS state=${state['data']} tcp=${tcpEcho.length} udp=${udpEcho.length}');

    // The GUI constructs LinuxSession without explicit paths. Prove the
    // BPB_SESSION and BPB_ASSETS lookup path works too.
    final discovered = LinuxSession(
      helper: '/nonexistent/bpb-net',
      pkexec: '/nonexistent/pkexec',
    );
    try {
      await discovered.ensureStarted();
      final raw = await discovered.request(
        'state',
        const <String, dynamic>{},
        const Duration(seconds: 10),
      );
      if (raw is! Map || raw['state'] != 'disconnected') {
        throw StateError('discovered session state is $raw');
      }
      stdout.writeln('ADAPTER_DISCOVERY_PASS');
    } finally {
      await discovered.stop();
    }
  } catch (e) {
    stderr.writeln('ADAPTER_FAIL: $e');
    stderr.writeln('diagnostics: ${session.diagnostics}');
    stderr.writeln('events: ${jsonEncode(events)}');
    await session.stop();
    exitCode = 1;
  } finally {
    await subscription.cancel();
    tcpServer.close();
    udpServer.close();
  }
}

class _Reader {
  final Socket socket;
  final List<int> _buffer = [];
  final List<Completer<void>> _waiters = [];
  Object? _error;
  bool _done = false;
  late final StreamSubscription<List<int>> _subscription;

  _Reader(this.socket) {
    _subscription = socket.listen(
      (data) {
        _buffer.addAll(data);
        _wake();
      },
      onError: (Object error) {
        _error = error;
        _done = true;
        _wake();
      },
      onDone: () {
        _done = true;
        _wake();
      },
      cancelOnError: true,
    );
  }

  Future<Uint8List> read(int count) async {
    while (_buffer.length < count) {
      if (_error != null) throw _error!;
      if (_done) throw StateError('socket closed with ${_buffer.length} of $count bytes');
      final waiter = Completer<void>();
      _waiters.add(waiter);
      await waiter.future;
    }
    final out = Uint8List.fromList(_buffer.sublist(0, count));
    _buffer.removeRange(0, count);
    return out;
  }

  Future<void> write(List<int> data) async {
    socket.add(data);
    await socket.flush();
  }

  Future<void> close() async {
    await _subscription.cancel();
    socket.destroy();
  }

  void _wake() {
    final waiters = List<Completer<void>>.from(_waiters);
    _waiters.clear();
    for (final waiter in waiters) {
      waiter.complete();
    }
  }
}

Future<int> _freePort() async {
  final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = socket.port;
  await socket.close();
  return port;
}

Future<Uint8List> _tcpThroughSocks(
  int socksPort,
  String host,
  int port,
  List<int> payload,
) async {
  final socket = await Socket.connect(
    InternetAddress.loopbackIPv4.address,
    socksPort,
    timeout: const Duration(seconds: 5),
  );
  final reader = _Reader(socket);
  try {
    await reader.write([5, 1, 0]);
    final greeting = await reader.read(2);
    if (greeting[0] != 5 || greeting[1] != 0) {
      throw StateError('SOCKS greeting reply $greeting');
    }
    await reader.write(_connectRequest(host, port));
    await _readSocksReply(reader);
    await reader.write(payload);
    return await reader.read(payload.length);
  } finally {
    await reader.close();
  }
}

Future<Uint8List> _udpThroughSocks(
  int socksPort,
  String host,
  int port,
  List<int> payload,
) async {
  final socket = await Socket.connect(
    InternetAddress.loopbackIPv4.address,
    socksPort,
    timeout: const Duration(seconds: 5),
  );
  final reader = _Reader(socket);
  RawDatagramSocket? udp;
  StreamSubscription<RawSocketEvent>? subscription;
  try {
    await reader.write([5, 1, 0]);
    final greeting = await reader.read(2);
    if (greeting[0] != 5 || greeting[1] != 0) {
      throw StateError('SOCKS greeting reply $greeting');
    }
    await reader.write([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    final bind = await _readSocksReply(reader);
    final relay = bind.$1 == '0.0.0.0' || bind.$1 == '::'
        ? InternetAddress.loopbackIPv4.address
        : bind.$1;
    udp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
    final received = Completer<Datagram>();
    subscription = udp.listen((event) {
      if (event != RawSocketEvent.read || received.isCompleted) return;
      final datagram = udp!.receive();
      if (datagram != null) received.complete(datagram);
    });
    final packet = <int>[0, 0, 0, 1, ..._ipv4(host), port >> 8 & 0xff, port & 0xff, ...payload];
    udp.send(packet, InternetAddress(relay), bind.$2);
    final datagram = await received.future.timeout(const Duration(seconds: 15));
    return _udpPayload(datagram.data);
  } finally {
    await subscription?.cancel();
    udp?.close();
    await reader.close();
  }
}

List<int> _connectRequest(String host, int port) {
  return [5, 1, 0, 1, ..._ipv4(host), port >> 8 & 0xff, port & 0xff];
}

List<int> _ipv4(String host) {
  final raw = InternetAddress(host).rawAddress;
  if (raw.length != 4) throw ArgumentError('$host is not IPv4');
  return raw;
}

Future<(String, int)> _readSocksReply(_Reader reader) async {
  final head = await reader.read(4);
  if (head[0] != 5) throw StateError('SOCKS version ${head[0]}');
  if (head[1] != 0) throw StateError('SOCKS reply code ${head[1]}');
  String host;
  switch (head[3]) {
    case 1:
      host = InternetAddress.fromRawAddress(await reader.read(4)).address;
    case 3:
      final length = await reader.read(1);
      host = utf8.decode(await reader.read(length[0]));
    case 4:
      host = InternetAddress.fromRawAddress(await reader.read(16)).address;
    default:
      throw StateError('SOCKS address type ${head[3]}');
  }
  final portBytes = await reader.read(2);
  return (host, portBytes[0] << 8 | portBytes[1]);
}

Uint8List _udpPayload(Uint8List data) {
  if (data.length < 4) throw StateError('short SOCKS UDP reply');
  if (data[0] != 0 || data[1] != 0) throw StateError('SOCKS UDP reserved bytes');
  if (data[2] != 0) throw StateError('fragmented SOCKS UDP reply');
  var offset = 4;
  switch (data[3]) {
    case 1:
      offset += 4;
    case 3:
      offset += 1 + data[4];
    case 4:
      offset += 16;
    default:
      throw StateError('SOCKS UDP address type ${data[3]}');
  }
  offset += 2;
  if (offset > data.length) throw StateError('truncated SOCKS UDP reply');
  return Uint8List.fromList(data.sublist(offset));
}

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Future<bool> _portClosed(int port) async {
  final deadline = DateTime.now().add(const Duration(seconds: 2));
  while (DateTime.now().isBefore(deadline)) {
    try {
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4.address,
        port,
        timeout: const Duration(milliseconds: 200),
      );
      socket.destroy();
    } on SocketException {
      return true;
    }
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  return false;
}
