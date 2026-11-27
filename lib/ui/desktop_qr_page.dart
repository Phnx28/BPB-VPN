import 'dart:io';

import 'package:flutter/material.dart';
import 'package:material_symbols_icons/symbols.dart';

import '../services/desktop/desktop_channel.dart';
import '../services/desktop/linux_qr.dart';

/// Scan a QR code on Linux: one webcam frame through ffmpeg or an image file, decoded by
/// zbarimg. Pops with the code's text.
class DesktopQrPage extends StatefulWidget {
  const DesktopQrPage({super.key});

  @override
  State<DesktopQrPage> createState() => _DesktopQrPageState();
}

class _DesktopQrPageState extends State<DesktopQrPage> {
  bool _busy = false;
  String? _error;

  Future<void> _run(Future<String?> Function() scan) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final text = await scan();
      if (!mounted) return;
      if (text == null) {
        setState(() => _error = 'No QR code found. Try again.');
      } else {
        Navigator.of(context).pop(text);
      }
    } on QrScanException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } catch (e) {
      if (mounted) setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _fromCamera() => _run(() => LinuxQr.scanCamera());

  Future<void> _fromFile() => _run(() async {
    final file = await DesktopChannel.pickFile(
      title: 'Choose a QR code image',
      extensions: const ['png', 'jpg', 'jpeg', 'webp', 'bmp'],
    );
    if (file == null) return null;
    final dir = await Directory.systemTemp.createTemp('bpb-qr-');
    try {
      final image = File('${dir.path}/${file.name}');
      await image.writeAsBytes(file.bytes);
      return await LinuxQr.decodeImageFile(image);
    } finally {
      try {
        dir.deleteSync(recursive: true);
      } catch (_) {}
    }
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('Scan QR code')),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              spacing: 16,
              children: [
                const Icon(Symbols.qr_code_scanner_rounded, size: 64),
                Text(
                  'Use the webcam, or an image of the code.',
                  style: theme.textTheme.bodyLarge,
                  textAlign: TextAlign.center,
                ),
                if (_busy) const LinearProgressIndicator(),
                if (_error != null)
                  Text(
                    _error!,
                    style: TextStyle(color: theme.colorScheme.error),
                    textAlign: TextAlign.center,
                  ),
                FilledButton.icon(
                  onPressed: _busy ? null : _fromCamera,
                  icon: const Icon(Symbols.photo_camera_rounded),
                  label: const Text('Use camera'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : _fromFile,
                  icon: const Icon(Symbols.image_rounded),
                  label: const Text('Choose image'),
                ),
                Text(
                  'The camera needs ffmpeg; decoding needs zbarimg (package zbar).',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                  textAlign: TextAlign.center,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
