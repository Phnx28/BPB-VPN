import 'package:bpb/services/desktop/desktop_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('bpb/desktop');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('unlockKeyring returns the native answer', () async {
    final answers = [true, false];
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return answers[calls.length - 1];
    });

    expect(await DesktopChannel.unlockKeyring(), isTrue);
    expect(await DesktopChannel.unlockKeyring(), isFalse);
    expect(calls.map((call) => call.method), everyElement('unlockKeyring'));
    expect(calls, hasLength(2));
  });

  test('unlockKeyring is false when no native runner answers', () async {
    expect(await DesktopChannel.unlockKeyring(), isFalse);
  });
}
