import 'dart:io';

import 'package:bpb/services/desktop/linux_qr.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('reads the first line zbarimg prints', () async {
    final image = File('/tmp/unused-qr.png');
    final text = await LinuxQr.decodeImageFile(
      image,
      run: (program, args) async {
        expect(program, 'zbarimg');
        expect(args, contains(image.path));
        return ProcessResult(1, 0, 'vless://uuid@host:443?type=ws\n', '');
      },
    );
    expect(text, 'vless://uuid@host:443?type=ws');
  });

  test(
    'an image with no barcode is null, a broken zbarimg is an error',
    () async {
      final image = File('/tmp/unused-qr.png');
      expect(
        await LinuxQr.decodeImageFile(
          image,
          run: (_, _) async => ProcessResult(1, 4, '', ''),
        ),
        isNull,
      );
      await expectLater(
        LinuxQr.decodeImageFile(
          image,
          run: (_, _) async => ProcessResult(1, 2, '', 'not an image'),
        ),
        throwsA(isA<QrScanException>()),
      );
    },
  );

  test('a missing zbarimg says which package is needed', () async {
    await expectLater(
      LinuxQr.decodeImageFile(
        File('/tmp/unused-qr.png'),
        run: (program, args) async =>
            throw ProcessException(program, args, 'not found', 2),
      ),
      throwsA(
        isA<QrScanException>().having(
          (e) => e.message,
          'message',
          contains('zbar'),
        ),
      ),
    );
  });

  test('the camera captures one frame with ffmpeg, then decodes it', () async {
    final calls = <String>[];
    final text = await LinuxQr.scanCamera(
      run: (program, args) async {
        calls.add('$program ${args.join(' ')}');
        if (program == 'ffmpeg') {
          return ProcessResult(1, 0, '', '');
        }
        return ProcessResult(1, 0, 'https://example.com/config\n', '');
      },
    );
    expect(text, 'https://example.com/config');
    expect(calls.first, contains('ffmpeg'));
    expect(calls.first, contains('/dev/video0'));
    expect(calls.first, contains('-frames:v'));
    expect(calls.last, startsWith('zbarimg'));
  });
}
