import 'dart:io';

import 'package:bpb/services/desktop/desktop_apps.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('reads only the [Desktop Entry] group', () {
    final keys = parseDesktopEntry('''
# comment
[Desktop Entry]
Type=Application
Name=Firefox
Icon=firefox

[Desktop Action new]
Name=New Window
''');
    expect(keys['Type'], 'Application');
    expect(keys['Name'], 'Firefox');
    expect(keys['Icon'], 'firefox');
    expect(keys.containsKey('Name'), isTrue);
    expect(keys.length, 3);
  });

  test(
    'lists visible applications, sorted, with system entries flagged',
    () async {
      final root = await Directory.systemTemp.createTemp('bpb-apps-');
      addTearDown(() => root.delete(recursive: true));
      final apps = Directory('${root.path}/applications')
        ..createSync(recursive: true);
      File('${apps.path}/firefox.desktop').writeAsStringSync('''
[Desktop Entry]
Type=Application
Name=Firefox
Icon=firefox
Exec=firefox %u
''');
      File('${apps.path}/zed.desktop').writeAsStringSync('''
[Desktop Entry]
Type=Application
Name=Zed
Exec=zed
''');
      File('${apps.path}/hidden.desktop').writeAsStringSync('''
[Desktop Entry]
Type=Application
Name=Hidden
Hidden=true
''');
      File('${apps.path}/helper.desktop').writeAsStringSync('''
[Desktop Entry]
Type=Application
Name=Helper
NoDisplay=true
''');
      File('${apps.path}/link.desktop').writeAsStringSync('''
[Desktop Entry]
Type=Link
Name=Not an app
''');
      File('${apps.path}/icon.png').writeAsBytesSync([1, 2, 3]);

      final icons = Directory('${root.path}/icons/hicolor/64x64/apps')
        ..createSync(recursive: true);
      File('${icons.path}/firefox.png').writeAsBytesSync([9, 8, 7]);

      final installed = installedDesktopApps(
        roots: [apps.path],
        environment: const {'HOME': '/nonexistent', 'XDG_DATA_DIRS': ''},
      );

      expect(installed.map((a) => a.label), ['Firefox', 'Zed']);
      expect(installed.every((a) => a.isSystem), isTrue);
      final firefox = installed.first;
      expect(firefox.packageName, 'firefox.desktop');
      expect(firefox.icon, [9, 8, 7]);
      expect(installed.last.icon, isNull);
    },
  );
}
