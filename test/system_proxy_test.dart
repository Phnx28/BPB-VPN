import 'dart:io';

import 'package:bpb/services/desktop/system_proxy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'saves the old desktop proxy once, applies BPB, then restores',
    () async {
      final dir = await Directory.systemTemp.createTemp('bpb-proxy-');
      addTearDown(() => dir.delete(recursive: true));
      final state = File('${dir.path}/system-proxy.json');
      final calls = <List<String>>[];
      Future<ProcessResult> run(String program, List<String> args) async {
        calls.add([program, ...args]);
        if (args.first == 'writable') {
          return ProcessResult(1, 0, 'true\n', '');
        }
        if (args.first == 'get') {
          return ProcessResult(1, 0, "'none'\n", '');
        }
        return ProcessResult(1, 0, '', '');
      }

      final proxy = SystemProxy(runner: run, state: state);
      expect(await proxy.enable(), isTrue);
      expect(state.existsSync(), isTrue);
      bool called(List<String> expected) =>
          calls.any((call) => call.join(' ') == expected.join(' '));
      expect(
        called([
          'gsettings',
          'set',
          'org.gnome.system.proxy',
          'mode',
          "'manual'",
        ]),
        isTrue,
      );
      expect(
        called([
          'gsettings',
          'set',
          'org.gnome.system.proxy.http',
          'port',
          '10818',
        ]),
        isTrue,
      );

      calls.clear();
      expect(await proxy.restore(), isTrue);
      expect(state.existsSync(), isFalse);
      expect(
        called([
          'gsettings',
          'set',
          'org.gnome.system.proxy',
          'mode',
          "'none'",
        ]),
        isTrue,
      );

      // Nothing saved: leave the desktop alone.
      calls.clear();
      expect(await proxy.restore(), isFalse);
      expect(calls, isEmpty);
    },
  );

  test('a failed restore keeps the checkpoint for the next recover', () async {
    final dir = await Directory.systemTemp.createTemp('bpb-proxy-');
    addTearDown(() => dir.delete(recursive: true));
    final state = File('${dir.path}/system-proxy.json');
    var failSet = false;
    Future<ProcessResult> run(String program, List<String> args) async {
      if (args.first == 'writable') {
        return ProcessResult(1, 0, 'true\n', '');
      }
      if (args.first == 'get') return ProcessResult(1, 0, "'none'\n", '');
      return ProcessResult(1, failSet ? 1 : 0, '', '');
    }

    final proxy = SystemProxy(runner: run, state: state);
    expect(await proxy.enable(), isTrue);
    failSet = true;
    expect(await proxy.restore(), isFalse);
    expect(state.existsSync(), isTrue);
    failSet = false;
    expect(await proxy.restore(), isTrue);
    expect(state.existsSync(), isFalse);
  });

  test('does nothing when the schema is not writable', () async {
    final dir = await Directory.systemTemp.createTemp('bpb-proxy-');
    addTearDown(() => dir.delete(recursive: true));
    final proxy = SystemProxy(
      state: File('${dir.path}/system-proxy.json'),
      runner: (program, args) async => ProcessResult(1, 0, 'false\n', ''),
    );
    expect(await proxy.enable(), isFalse);
    expect(proxy.stateFile.existsSync(), isFalse);
  });
}
