import 'dart:convert';
import 'dart:io';

import '../local_proxy.dart';

typedef CommandRunner = Future<ProcessResult> Function(
  String program,
  List<String> arguments,
);

/// The optional "Set system proxy" setting on GNOME-based desktops: points the desktop's
/// HTTP/HTTPS/SOCKS proxy at BPB's local mixed inbound while connected, and puts the
/// previous values back on disconnect. KDE and other desktops ignore gsettings, so this
/// is best effort and never touches anything else.
///
/// The previous values are saved before the first change, so a crash can restore them on
/// the next launch ([recover]).
class SystemProxy {
  static int get port => LocalProxy.port;

  final CommandRunner run;
  final File stateFile;

  SystemProxy({CommandRunner? runner, File? state})
    : run = runner ?? Process.run,
      stateFile = state ?? _defaultStateFile();

  static File _defaultStateFile() {
    final home = Platform.environment['HOME'] ?? '.';
    final stateHome =
        Platform.environment['XDG_STATE_HOME'] ?? '$home/.local/state';
    return File('$stateHome/bpb/system-proxy.json');
  }

  static const _keys = [
    'org.gnome.system.proxy mode',
    'org.gnome.system.proxy.http host',
    'org.gnome.system.proxy.http port',
    'org.gnome.system.proxy.https host',
    'org.gnome.system.proxy.https port',
    'org.gnome.system.proxy.socks host',
    'org.gnome.system.proxy.socks port',
  ];

  Future<bool> isAvailable() async {
    try {
      final result = await run('gsettings', [
        'writable',
        'org.gnome.system.proxy',
        'mode',
      ]);
      return result.exitCode == 0 &&
          '${result.stdout}'.trim().toLowerCase() == 'true';
    } catch (_) {
      return false;
    }
  }

  /// Saves the current values (once) and switches the desktop proxy to BPB's port.
  Future<bool> enable() async {
    if (!await isAvailable()) return false;
    try {
      if (!stateFile.existsSync()) {
        final saved = <String, String>{};
        for (final key in _keys) {
          final parts = key.split(' ');
          final result = await run('gsettings', [
            'get',
            parts[0],
            parts.sublist(1).join(' '),
          ]);
          if (result.exitCode != 0) return false;
          saved[key] = '${result.stdout}'.trim();
        }
        stateFile.parent.createSync(recursive: true);
        stateFile.writeAsStringSync(jsonEncode(saved));
      }
      Future<bool> set(String key, String value) async {
        final parts = key.split(' ');
        final result = await run('gsettings', [
          'set',
          parts[0],
          parts.sublist(1).join(' '),
          value,
        ]);
        return result.exitCode == 0;
      }

      final values = {
        'org.gnome.system.proxy.http host': "'127.0.0.1'",
        'org.gnome.system.proxy.http port': '$port',
        'org.gnome.system.proxy.https host': "'127.0.0.1'",
        'org.gnome.system.proxy.https port': '$port',
        'org.gnome.system.proxy.socks host': "'127.0.0.1'",
        'org.gnome.system.proxy.socks port': '$port',
        'org.gnome.system.proxy mode': "'manual'",
      };
      for (final entry in values.entries) {
        if (!await set(entry.key, entry.value)) return false;
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  /// Puts back what [enable] saved. Leaves the desktop alone when nothing was saved.
  Future<bool> restore() async {
    if (!stateFile.existsSync()) return false;
    try {
      final saved = Map<String, dynamic>.from(
        jsonDecode(stateFile.readAsStringSync()) as Map,
      );
      var ok = true;
      for (final entry in saved.entries) {
        final parts = entry.key.split(' ');
        final result = await run('gsettings', [
          'set',
          parts[0],
          parts.sublist(1).join(' '),
          '${entry.value}',
        ]);
        ok = ok && result.exitCode == 0;
      }
      // Keep the checkpoint when any value could not be put back: the next recover
      // retries instead of leaving the desktop pointing at a dead proxy.
      if (ok) stateFile.deleteSync();
      return ok;
    } catch (_) {
      return false;
    }
  }

  /// Restores values left behind by a crashed session.
  Future<void> recover() => restore();
}
