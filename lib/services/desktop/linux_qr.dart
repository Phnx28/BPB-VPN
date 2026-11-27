import 'dart:async';
import 'dart:io';

/// A QR scan that needs a program the desktop does not have.
class QrScanException implements Exception {
  final String message;
  const QrScanException(this.message);

  @override
  String toString() => message;
}

typedef QrRunner = Future<ProcessResult> Function(
  String program,
  List<String> arguments,
);

/// Camera / image QR decoding on Linux without a Flutter plugin: ffmpeg grabs one frame
/// from the webcam and zbarimg reads the code (package "zbar" / "zbar-tools").
class LinuxQr {
  /// The first code in [image], or null when the image has none.
  static Future<String?> decodeImageFile(
    File image, {
    QrRunner run = Process.run,
  }) async {
    final ProcessResult result;
    try {
      result = await run('zbarimg', ['--quiet', '--raw', image.path]);
    } on ProcessException {
      throw const QrScanException(
        'QR decoding needs zbarimg. Install the zbar package.',
      );
    }
    if (result.exitCode != 0) {
      final error = '${result.stderr}'.trim();
      if (result.exitCode == 4 || error.contains('No barcode')) return null;
      throw QrScanException(
        error.isEmpty ? 'zbarimg failed (exit ${result.exitCode}).' : error,
      );
    }
    for (final line in '${result.stdout}'.split(RegExp(r'\r?\n'))) {
      final text = line.trim();
      if (text.isNotEmpty) return text;
    }
    return null;
  }

  /// One frame from [device] (usually /dev/video0), decoded like [decodeImageFile].
  static Future<String?> scanCamera({
    String device = '/dev/video0',
    QrRunner run = Process.run,
  }) async {
    final dir = await Directory.systemTemp.createTemp('bpb-qr-');
    final frame = File('${dir.path}/frame.png');
    try {
      final ProcessResult capture;
      try {
        capture = await run('ffmpeg', [
          '-hide_banner',
          '-loglevel',
          'error',
          '-y',
          '-f',
          'v4l2',
          '-i',
          device,
          '-frames:v',
          '1',
          frame.path,
        ]).timeout(const Duration(seconds: 15));
      } on ProcessException {
        throw const QrScanException(
          'Camera capture needs ffmpeg. Install ffmpeg, or choose an image file.',
        );
      } on TimeoutException {
        throw const QrScanException('The camera did not answer.');
      }
      if (capture.exitCode != 0) {
        final error = '${capture.stderr}'.trim();
        throw QrScanException(
          error.isEmpty
              ? 'Camera capture failed (exit ${capture.exitCode}).'
              : error,
        );
      }
      return await decodeImageFile(frame, run: run);
    } finally {
      try {
        dir.deleteSync(recursive: true);
      } catch (_) {
        // A leftover temp frame is harmless.
      }
    }
  }
}
