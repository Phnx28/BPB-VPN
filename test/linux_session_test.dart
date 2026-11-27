import 'dart:io';

import 'package:bpb/services/desktop/linux_session.dart';
import 'package:bpb/services/desktop/session_channel.dart';
import 'package:flutter_test/flutter_test.dart';

/// A minimal bpb-session: binds the socket it is given, answers requests, emits one
/// state event per start, and exits when its peer closes (or after stop).
const _fakeSession = r'''
import json, socket, sys
argv = sys.argv
socket_path = argv[argv.index("--socket") + 1]
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(socket_path)
server.listen(1)
conn, _ = server.accept()
stream = conn.makefile("rwb")
def send(message):
    stream.write((json.dumps(message) + "\n").encode())
    stream.flush()
for line in stream:
    request = json.loads(line)
    method = request["method"]
    if method == "stop":
        send({"id": request["id"], "result": None})
        break
    send({"id": request["id"], "result": method})
    if method == "start":
        send({"event": "state", "data": {
            "state": "connected", "error": None, "connectedAt": 1700000000000}})
conn.close()
server.close()
''';

/// Accepts one connection, then closes it without answering: the session socket
/// reaches EOF while the child is still alive.
const _crashSession = r'''
import socket, sys, time
argv = sys.argv
socket_path = argv[argv.index("--socket") + 1]
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(socket_path)
server.listen(1)
conn, _ = server.accept()
conn.close()
time.sleep(30)
''';

void main() {
  test('starts the sibling process and talks over its socket', () async {
    final dir = await Directory.systemTemp.createTemp('bpb-session-launch-');
    addTearDown(() => dir.delete(recursive: true));
    final fake = File('${dir.path}/fake_session.py')
      ..writeAsStringSync(_fakeSession);
    final script = File('${dir.path}/bpb-session')
      ..writeAsStringSync('#!/bin/sh\nexec python3 "${fake.path}" "\$@"\n');
    await Process.run('chmod', ['755', script.path]);
    final assets = Directory('${dir.path}/assets')..createSync();

    final session = LinuxSession(
      binary: script.path,
      assets: assets.path,
      helper: '${dir.path}/no-helper',
      pkexec: '${dir.path}/no-pkexec',
    );
    addTearDown(session.stop);

    final event = session.events.first;
    await session.ensureStarted();
    expect(session.isRunning, isTrue);
    expect(await session.request('start'), 'start');
    final state = await event.timeout(const Duration(seconds: 5));
    expect(state['event'], 'state');
    expect((state['data'] as Map)['state'], 'connected');

    await session.stop();
    expect(session.isRunning, isFalse);
  });

  test(
    'a socket EOF reports one disconnected event and reaps the child',
    () async {
      final dir = await Directory.systemTemp.createTemp('bpb-session-crash-');
      addTearDown(() => dir.delete(recursive: true));
      final fake = File('${dir.path}/fake_session.py')
        ..writeAsStringSync(_crashSession);
      final script = File('${dir.path}/bpb-session')
        ..writeAsStringSync('#!/bin/sh\nexec python3 "${fake.path}" "\$@"\n');
      await Process.run('chmod', ['755', script.path]);
      final assets = Directory('${dir.path}/assets')..createSync();
      final session = LinuxSession(binary: script.path, assets: assets.path);
      addTearDown(session.stop);

      final events = <Map<String, dynamic>>[];
      final subscription = session.events.listen(events.add);
      addTearDown(subscription.cancel);
      await session.ensureStarted();
      final deadline = DateTime.now().add(const Duration(seconds: 5));
      while (events.isEmpty && DateTime.now().isBefore(deadline)) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(events, hasLength(1));
      expect(events.single['event'], 'state');
      expect((events.single['data'] as Map)['state'], 'disconnected');
      expect((events.single['data'] as Map)['error'], contains('stopped'));
      // The child is reaped, so isRunning turns false; the late exit event does not
      // report a second disconnect.
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(session.isRunning, isFalse);
      expect(events, hasLength(1));
    },
  );

  test(
    'removes stale private dirs of dead processes in the runtime dir',
    () async {
      final runtime = await Directory.systemTemp.createTemp('bpb-runtime-');
      addTearDown(() => runtime.delete(recursive: true));
      final parent = Directory('${runtime.path}/bpb')
        ..createSync(recursive: true);
      final stale = Directory('${parent.path}/run-999999-stale')
        ..createSync(recursive: true);
      final live = Directory('${parent.path}/run-$pid-live')
        ..createSync(recursive: true);
      addTearDown(() {
        if (stale.existsSync()) stale.deleteSync(recursive: true);
        if (live.existsSync()) live.deleteSync(recursive: true);
      });
      expect(Directory('/proc/999999').existsSync(), isFalse);

      final dir = await Directory.systemTemp.createTemp('bpb-session-sweep-');
      addTearDown(() => dir.delete(recursive: true));
      final fake = File('${dir.path}/fake_session.py')
        ..writeAsStringSync(_crashSession);
      final script = File('${dir.path}/bpb-session')
        ..writeAsStringSync('#!/bin/sh\nexec python3 "${fake.path}" "\$@"\n');
      await Process.run('chmod', ['755', script.path]);
      final assets = Directory('${dir.path}/assets')..createSync();
      final session = LinuxSession(
        binary: script.path,
        assets: assets.path,
        runtimeDir: runtime.path,
      );
      addTearDown(session.stop);
      await session.ensureStarted();

      expect(stale.existsSync(), isFalse);
      expect(live.existsSync(), isTrue);
    },
  );

  test('stop cancels a launch instead of waiting out the timeout', () async {
    final dir = await Directory.systemTemp.createTemp('bpb-session-cancel-');
    addTearDown(() => dir.delete(recursive: true));
    final script = File('${dir.path}/bpb-session')
      ..writeAsStringSync('#!/bin/sh\nsleep 30\n');
    await Process.run('chmod', ['755', script.path]);
    final assets = Directory('${dir.path}/assets')..createSync();
    final session = LinuxSession(binary: script.path, assets: assets.path);
    addTearDown(session.stop);

    final start = session.ensureStarted();
    final failed = expectLater(start, throwsA(isA<SessionException>()));
    await Future<void>.delayed(const Duration(milliseconds: 300));
    final watch = Stopwatch()..start();
    await session.stop().timeout(const Duration(seconds: 5));
    expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
    await failed;
    expect(session.isRunning, isFalse);
  });

  test('VPN mode refuses to start without the bpb-net helper', () async {
    final dir = await Directory.systemTemp.createTemp('bpb-session-helper-');
    addTearDown(() => dir.delete(recursive: true));
    final binary = File('${dir.path}/bpb-session')
      ..writeAsStringSync('#!/bin/sh\nexit 0\n');
    await Process.run('chmod', ['755', binary.path]);
    final assets = Directory('${dir.path}/assets')..createSync();
    final session = LinuxSession(
      binary: binary.path,
      assets: assets.path,
      helper: '${dir.path}/missing-bpb-net',
      pkexec: '${dir.path}/missing-pkexec',
    );
    addTearDown(session.stop);
    await expectLater(
      session.ensureStarted(privileged: true),
      throwsA(
        isA<SessionException>().having(
          (e) => e.message,
          'message',
          contains('bpb-net'),
        ),
      ),
    );
  });
}
