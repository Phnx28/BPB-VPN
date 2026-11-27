import 'package:flutter/services.dart';

/// Native desktop tidbits implemented by the Linux runner (linux/runner/my_application.cc):
/// GTK file dialogs, opening a URL, desktop notifications and unlocking the login
/// keyring. Tests mock `bpb/desktop`.
class DesktopChannel {
  static const _channel = MethodChannel('bpb/desktop');

  /// Opens the GTK file picker. Returns the chosen file's name and bytes, or null.
  static Future<({String name, Uint8List bytes})?> pickFile({
    String title = 'Open file',
    List<String> extensions = const [],
  }) async {
    final result = await _channel.invokeMapMethod<String, dynamic>('pickFile', {
      'title': title,
      'extensions': extensions,
    });
    if (result == null) return null;
    final data = result['data'];
    return (
      name: '${result['name'] ?? 'file'}',
      bytes: data is Uint8List
          ? data
          : Uint8List.fromList((data as List).cast<int>()),
    );
  }

  /// Opens the GTK save dialog and writes [bytes]. Returns the path, or null if cancelled.
  static Future<String?> saveFile({
    required String name,
    required Uint8List bytes,
    String title = 'Save file',
  }) => _channel.invokeMethod<String>('saveFile', {
    'title': title,
    'name': name,
    'data': bytes,
  });

  /// Opens a URL with the desktop's default handler.
  static Future<bool> openUrl(String url) async =>
      await _channel.invokeMethod<bool>('openUrl', {'url': url}) ?? false;

  /// Shows a desktop notification, if the desktop has a notification service.
  static Future<void> notify({required String title, String? body}) =>
      _channel.invokeMethod('notify', {'title': title, 'body': body ?? ''});

  /// Unlocks the login keyring through the desktop's own Secret Service prompt.
  /// True when the default keyring is unlocked now; false when the user dismissed
  /// the prompt, no default keyring exists, the service is unavailable, or the
  /// attempt failed. The password never reaches BPB.
  static Future<bool> unlockKeyring() async {
    try {
      return await _channel.invokeMethod<bool>('unlockKeyring') ?? false;
    } on MissingPluginException {
      return false; // Not the Linux runner: nothing to unlock.
    }
  }

  /// A "toggle" command from the GTK runner: a second `bpb --toggle` launch is
  /// forwarded here instead of opening another window.
  static void handleToggle(void Function() onToggle) {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'toggle') onToggle();
      return null;
    });
  }
}
