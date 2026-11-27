import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bpb/services/desktop/session_channel.dart';
import 'package:flutter_test/flutter_test.dart';

/// A real Unix-socket server standing in for bpb-session.
class FakeSession {
  final Directory dir;
  final ServerSocket server;
  final SessionChannel channel;
  final Socket peer;
  final _requests = StreamController<Map<String, dynamic>>.broadcast();

  FakeSession._(this.dir, this.server, this.channel, this.peer) {
    peer
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          final decoded = jsonDecode(line);
          if (decoded is Map) {
            _requests.add(Map<String, dynamic>.from(decoded));
          }
        });
  }

  static Future<FakeSession> start() async {
    final dir = await Directory.systemTemp.createTemp('bpb-session-test');
    final path = '${dir.path}/session.sock';
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    final client = await Socket.connect(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    final peer = await server.first;
    return FakeSession._(
      dir,
      server,
      SessionChannel(client, defaultTimeout: const Duration(milliseconds: 300)),
      peer,
    );
  }

  Stream<Map<String, dynamic>> get requests => _requests.stream;

  void send(Map<String, dynamic> message) =>
      peer.write('${jsonEncode(message)}\n');

  Future<void> close() async {
    await channel.close();
    try {
      await peer.close();
    } catch (_) {
      // The test may already have closed it.
    }
    await server.close();
    await dir.delete(recursive: true);
  }
}

void main() {
  test('answers are matched to their request id', () async {
    final fake = await FakeSession.start();
    addTearDown(fake.close);
    final requests = <Map<String, dynamic>>[];
    final subscription = fake.requests.listen((request) {
      requests.add(request);
      fake.send({'id': request['id'], 'result': 'for-${request['method']}'});
    });
    addTearDown(subscription.cancel);

    final results = await Future.wait([
      fake.channel.request('one'),
      fake.channel.request('two'),
    ]);
    expect(results, ['for-one', 'for-two']);
    expect(requests.map((r) => r['method']), ['one', 'two']);
    expect(requests.first['id'], 1);
  });

  test('an error answer becomes a SessionException', () async {
    final fake = await FakeSession.start();
    addTearDown(fake.close);
    fake.requests.listen(
      (request) => fake.send({'id': request['id'], 'error': 'nope'}),
    );

    await expectLater(
      fake.channel.request('start'),
      throwsA(
        isA<SessionException>().having((e) => e.message, 'message', 'nope'),
      ),
    );
  });

  test('events are delivered while requests are pending', () async {
    final fake = await FakeSession.start();
    addTearDown(fake.close);
    fake.requests.listen((request) {
      fake.send({
        'event': 'state',
        'data': {'state': 'connected'},
      });
      fake.send({'id': request['id'], 'result': true});
    });

    final event = fake.channel.events.first;
    expect(await fake.channel.request('start'), true);
    expect((await event)['data'], {'state': 'connected'});
  });

  test('a closed socket fails pending requests', () async {
    final fake = await FakeSession.start();
    addTearDown(fake.close);
    final pending = fake.channel.request(
      'slow',
      const {},
      const Duration(seconds: 5),
    );
    fake.requests.listen((_) async {
      await fake.peer.close();
    });

    await expectLater(pending, throwsA(isA<SessionException>()));
  });

  test('a request that is never answered times out', () async {
    final fake = await FakeSession.start();
    addTearDown(fake.close);
    await expectLater(
      fake.channel.request('silent'),
      throwsA(
        isA<SessionException>().having(
          (e) => e.message,
          'message',
          contains('did not answer'),
        ),
      ),
    );
  });
}
