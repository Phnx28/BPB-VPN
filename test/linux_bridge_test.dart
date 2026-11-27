import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bpb/services/desktop/linux_bridge.dart';
import 'package:bpb/services/desktop/linux_session.dart';
import 'package:bpb/services/desktop/session_channel.dart';
import 'package:bpb/services/desktop/system_proxy.dart';
import 'package:bpb/services/vpn_channel.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeSession extends LinuxSession {
  FakeSession() : super(binary: '/nonexistent', assets: '/nonexistent');

  final controller = StreamController<Map<String, dynamic>>.broadcast();
  final calls = <(String, Map<String, dynamic>?)>[];
  int ensureCalls = 0;
  int stopCalls = 0;
  bool failStart = false;
  bool _running = false;

  @override
  Stream<Map<String, dynamic>> get events => controller.stream;

  @override
  bool get isRunning => _running;

  @override
  Future<void> ensureStarted({bool privileged = false}) async {
    ensureCalls++;
    _running = true;
  }

  @override
  Future<Object?> request(
    String method, [
    Map<String, dynamic>? args,
    Duration? timeout,
  ]) async {
    calls.add((method, args));
    if (method == 'start' && failStart) {
      throw const SessionException('start rejected');
    }
    if (method == 'checkDns') {
      return jsonEncode({'ok': true, 'latency': 12.5});
    }
    if (method == 'trafficStats') return {'proxyUp': 5, 'proxyDown': 7};
    return null;
  }

  @override
  Future<void> stop({bool keepEvents = false}) async {
    stopCalls++;
    _running = false;
  }
}

/// Counts enable/restore without touching gsettings.
class RecordingProxy extends SystemProxy {
  RecordingProxy()
    : super(
        state: File('/nonexistent/bpb-proxy.json'),
        runner: (_, _) async => ProcessResult(1, 0, 'false\n', ''),
      );

  int enabled = 0;
  int restored = 0;

  @override
  Future<bool> enable() async {
    enabled++;
    return true;
  }

  @override
  Future<bool> restore() async {
    restored++;
    return true;
  }
}

Future<void> _settle() =>
    Future<void>.delayed(const Duration(milliseconds: 30));

void main() {
  late FakeSession session;
  late Directory temp;
  late LinuxBridge bridge;

  setUp(() {
    session = FakeSession();
    temp = Directory.systemTemp.createTempSync('bpb-bridge-');
    bridge = LinuxBridge(
      session: session,
      proxy: SystemProxy(
        state: File('${temp.path}/proxy.json'),
        runner: (_, _) async => ProcessResult(1, 0, 'false\n', ''),
      ),
    );
  });

  tearDown(() async {
    bridge.dispose();
    await session.controller.close();
    temp.deleteSync(recursive: true);
  });

  test('state events become VpnStateEvent', () async {
    final event = bridge.states.first;
    session.controller.add({
      'event': 'state',
      'data': {
        'state': 'connected',
        'connectedAt': 1700000000000,
        'detail': 'Tor 45%',
      },
    });
    final state = await event;
    expect(state.status, VpnStatus.connected);
    expect(state.detail, 'Tor 45%');
    expect(
      state.connectedAt,
      DateTime.fromMillisecondsSinceEpoch(1700000000000),
    );
  });

  test('a dnsWarning is carried without becoming an error', () async {
    final event = bridge.states.first;
    session.controller.add({
      'event': 'state',
      'data': {
        'state': 'connected',
        'connectedAt': 1700000000000,
        'dnsWarning': 'DNS is not captured',
      },
    });
    final state = await event;
    expect(state.status, VpnStatus.connected);
    expect(state.error, isNull);
    expect(state.dnsWarning, 'DNS is not captured');
  });

  test('scanner data is accepted as a JSON string or an object', () async {
    final first = bridge.events.first;
    session.controller.add({
      'event': 'scanner',
      'data': jsonEncode({
        'type': 'done',
        'results': [
          {'ip': '192.0.2.1', 'httpMillis': 12.5},
        ],
      }),
    });
    expect((await first).results.single.ip, '192.0.2.1');

    final second = bridge.events.first;
    session.controller.add({
      'event': 'scanner',
      'data': {'type': 'stopped'},
    });
    expect((await second).type, 'stopped');
  });

  test('start forwards the Android channel arguments', () async {
    await bridge.start(
      config: const {'inbounds': []},
      remark: 'Worker',
      perAppMode: 'off',
      apps: const ['firefox.desktop'],
      mtu: 1500,
      proxyOnly: true,
      exitRegion: 'ir',
    );
    final (method, args) = session.calls.last;
    expect(method, 'start');
    expect(jsonDecode(args!['config'] as String), {'inbounds': []});
    expect(args['apps'], ['firefox.desktop']);
    expect(args['exitRegion'], 'ir');
    expect(args['proxyOnly'], true);
  });

  test('DNS and traffic results are decoded', () async {
    final dns = await bridge.checkDns({'host': '1.1.1.1'});
    expect(dns.ok, true);
    expect(dns.latency, 12.5);
    final traffic = await bridge.traffic();
    expect(traffic.up, 5);
    expect(traffic.totalUp, 0);
  });

  test(
    'connection state, not start(), applies the system proxy once',
    () async {
      final proxy = RecordingProxy();
      final connection = LinuxBridge(session: session, proxy: proxy);
      addTearDown(connection.dispose);

      Future<void> start() => connection.start(
        config: const {'inbounds': []},
        remark: 'Worker',
        perAppMode: 'off',
        apps: const [],
        mtu: 1500,
        appendHttpProxy: true,
        proxyOnly: true,
      );

      await start();
      expect(proxy.enabled, 0, reason: 'not connected yet');
      session.controller.add({
        'event': 'state',
        'data': {'state': 'connected', 'connectedAt': 1000},
      });
      await _settle();
      expect(proxy.enabled, 1);

      // Reconnect: connecting then connected, with no disconnected in between.
      await start();
      session.controller.add({
        'event': 'state',
        'data': {'state': 'connecting', 'connectedAt': 0},
      });
      session.controller.add({
        'event': 'state',
        'data': {'state': 'connected', 'connectedAt': 2000},
      });
      await _settle();
      expect(proxy.enabled, 2);
      expect(proxy.restored, 0, reason: 'the new connection wants the proxy');

      session.controller.add({
        'event': 'state',
        'data': {'state': 'disconnected', 'connectedAt': 0},
      });
      await _settle();
      expect(proxy.restored, 1);
    },
  );

  test('a failed start clears the proxy intent and restores', () async {
    final proxy = RecordingProxy();
    final connection = LinuxBridge(session: session, proxy: proxy);
    addTearDown(connection.dispose);

    Future<void> start() => connection.start(
      config: const {'inbounds': []},
      remark: 'Worker',
      perAppMode: 'off',
      apps: const [],
      mtu: 1500,
      appendHttpProxy: true,
      proxyOnly: true,
    );

    await start();
    session.controller.add({
      'event': 'state',
      'data': {'state': 'connected', 'connectedAt': 1000},
    });
    await _settle();
    expect(proxy.enabled, 1);

    session.failStart = true;
    await expectLater(start(), throwsA(isA<SessionException>()));
    await _settle();
    expect(proxy.restored, 1);
    expect(session.stopCalls, 1);
  });

  test('utility requests start the session lazily', () async {
    final proxy = RecordingProxy();
    final connection = LinuxBridge(session: session, proxy: proxy);
    addTearDown(connection.dispose);
    await connection.startSetupTor(const ['1.2.3.4:443']);
    expect(session.ensureCalls, 1);
    expect(session.calls.last.$1, 'startSetupTor');
  });

  test('stop falls back to the process and restores the proxy', () async {
    final proxy = RecordingProxy();
    final connection = LinuxBridge(session: session, proxy: proxy);
    addTearDown(connection.dispose);
    await connection.start(
      config: const {'inbounds': []},
      remark: 'Worker',
      perAppMode: 'off',
      apps: const [],
      mtu: 1500,
      appendHttpProxy: true,
      proxyOnly: true,
    );
    session.controller.add({
      'event': 'state',
      'data': {'state': 'connected', 'connectedAt': 1000},
    });
    await _settle();
    expect(proxy.enabled, 1);

    await connection.stop();
    expect(session.stopCalls, 1);
    expect(proxy.restored, 1);
  });

  test('geo assets go over the socket as base64', () async {
    await bridge.saveGeoAssets({
      'geoip.dat': (data: Uint8List.fromList([1, 2, 3]), sha256: 'abc'),
    });
    final (method, args) = session.calls.last;
    expect(method, 'saveGeoAssets');
    final file = (args!['files'] as Map)['geoip.dat'] as Map;
    expect(base64Decode(file['data'] as String), [1, 2, 3]);
    expect(file['sha256'], 'abc');
  });
}
