import 'dart:io';
import 'dart:typed_data';

import '../vpn_channel.dart';

/// The keys of a `.desktop` file's [Desktop Entry] group (comments and other groups skipped).
Map<String, String> parseDesktopEntry(String text) {
  final keys = <String, String>{};
  var inEntry = false;
  for (final raw in text.split(RegExp(r'\r?\n'))) {
    final line = raw.trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      inEntry = line == '[Desktop Entry]';
      continue;
    }
    if (!inEntry) continue;
    final eq = line.indexOf('=');
    if (eq <= 0) continue;
    keys.putIfAbsent(line.substring(0, eq), () => line.substring(eq + 1));
  }
  return keys;
}

/// Installed desktop applications, for Settings → Per-app proxy. A Linux "app" is a
/// `.desktop` entry: its ID (e.g. org.gnome.Nautilus.desktop) is the package name, its
/// Icon= name resolves to a PNG for the list.
List<InstalledApp> installedDesktopApps({
  List<String>? roots,
  Map<String, String>? environment,
}) {
  final env = environment ?? Platform.environment;
  final dataHome = env['XDG_DATA_HOME'] ?? '${env['HOME'] ?? ''}/.local/share';
  final dataDirs = (env['XDG_DATA_DIRS'] ?? '/usr/local/share:/usr/share')
      .split(':')
      .where((p) => p.isNotEmpty)
      .toList();
  final appRoots = <String>[
    ...?roots,
    if (roots == null) '$dataHome/applications',
    for (final dir in dataDirs) '$dir/applications',
  ];

  final byId = <String, InstalledApp>{};
  final userRoot = '$dataHome/applications';
  for (final root in appRoots) {
    final dir = Directory(root);
    if (!dir.existsSync()) continue;
    for (final entity in dir.listSync(followLinks: false)) {
      if (entity is! File || !entity.path.endsWith('.desktop')) continue;
      final id = entity.uri.pathSegments.last;
      final system = !entity.absolute.path.startsWith(userRoot);
      final entry = _appFromFile(entity, id, system, dir.path);
      if (entry != null) {
        // Earlier roots (user data, then XDG_DATA_DIRS order) win.
        byId.putIfAbsent(id, () => entry);
      }
    }
  }
  final apps = byId.values.toList()
    ..sort((a, b) => a.label.toLowerCase().compareTo(b.label.toLowerCase()));
  return apps;
}

InstalledApp? _appFromFile(File file, String id, bool system, String root) {
  final String text;
  try {
    if (file.lengthSync() > 256 * 1024) return null;
    text = file.readAsStringSync();
  } catch (_) {
    return null;
  }
  final keys = parseDesktopEntry(text);
  if (keys['Type'] != 'Application') return null;
  // Hidden and NoDisplay entries are helpers, not apps the user picks.
  if (keys['Hidden'] == 'true' || keys['NoDisplay'] == 'true') return null;
  final label = keys['Name']?.trim() ?? '';
  if (label.isEmpty) return null;
  return InstalledApp(id, label, system, _iconBytes(keys['Icon'], root));
}

Uint8List? _iconBytes(String? icon, String root) {
  if (icon == null || icon.trim().isEmpty) return null;
  final name = icon.trim();
  final candidates = <String>[];
  if (name.startsWith('/')) {
    candidates.add(name);
  } else {
    final base = name.replaceFirst(RegExp(r'\.(png|svg|xpm)$'), '');
    for (final size in ['64x64', '48x48', '128x128', '32x32', '256x256']) {
      candidates.add('$root/../icons/hicolor/$size/apps/$base.png');
      candidates.add('/usr/share/icons/hicolor/$size/apps/$base.png');
    }
    candidates.add('/usr/share/pixmaps/$base.png');
    candidates.add('/usr/share/pixmaps/$name');
  }
  for (final path in candidates) {
    final file = File(path);
    try {
      if (!file.existsSync() || file.lengthSync() > 512 * 1024) continue;
      return file.readAsBytesSync();
    } catch (_) {
      continue;
    }
  }
  return null;
}
