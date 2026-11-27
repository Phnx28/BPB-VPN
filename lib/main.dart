import 'dart:async';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';

import 'services/desktop/desktop_channel.dart';
import 'services/desktop/linux_bridge.dart';
import 'services/desktop/system_proxy.dart';
import 'services/scanner_channel.dart';
import 'services/vpn_channel.dart';
import 'state/app_state.dart';
import 'ui/home_page.dart';
import 'ui/setup_wizard.dart';
import 'ui/theme.dart';

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  if (Platform.isLinux) {
    // A previous run may have been killed while it set the desktop proxy.
    try {
      await SystemProxy().recover().timeout(const Duration(seconds: 3));
    } catch (_) {
      // No gsettings / no saved state: nothing to restore.
    }
    final bridge = LinuxBridge();
    VpnChannel.backend = bridge;
    ScannerChannel.backend = bridge;
  }
  final state = AppState();
  await state.init();
  runApp(BpbApp(state: state));
  if (Platform.isLinux) {
    // The GTK runner forwards a second launch here; on a desktop it owns the only
    // window, so the action toggles the running app instead of opening another.
    DesktopChannel.handleToggle(() => unawaited(state.toggle()));
    // The pinned GTK embedder turns a window close into System.requestAppExit, so
    // this runs before the process exits. A crash or kill skips it; startup
    // recovery of the proxy checkpoint covers that case.
    AppLifecycleListener(
      onExitRequested: () async {
        try {
          await VpnChannel.stop().timeout(const Duration(seconds: 10));
        } catch (_) {
          // The session may already be gone or not answer.
        }
        try {
          await SystemProxy().restore().timeout(const Duration(seconds: 5));
        } catch (_) {
          // Nothing was saved.
        }
        return AppExitResponse.exit;
      },
    );
    // The "Connect or Disconnect" desktop action opens the app with --toggle (or
    // BPB_TOGGLE=1 for launchers that cannot pass arguments).
    if (args.contains('--toggle') ||
        Platform.environment['BPB_TOGGLE'] == '1') {
      WidgetsBinding.instance.addPostFrameCallback((_) => state.toggle());
    }
  }
}

class BpbApp extends StatelessWidget {
  final AppState state;
  const BpbApp({super.key, required this.state});

  @override
  Widget build(BuildContext context) {
    return AppScope(
      state: state,
      // Rebuilds only when the theme colour or mode changes (picked in Settings).
      child: ListenableBuilder(
        listenable: Listenable.merge([state.themeColor, state.themeMode]),
        builder: (context, _) => MaterialApp(
          title: 'BPB',
          debugShowCheckedModeBanner: false,
          // Android can draw the app into the navigation bar area (notably with
          // gesture navigation). Keep every route's content above that inset.
          builder: (context, child) {
            final mediaQuery = MediaQuery.of(context);
            return MediaQuery(
              data: mediaQuery.copyWith(
                textScaler: const TextScaler.linear(1.1),
              ),
              child: SafeArea(
                top: false,
                child: child ?? const SizedBox.shrink(),
              ),
            );
          },
          theme: buildTheme(Brightness.light, state.themeColor.value),
          darkTheme: buildTheme(Brightness.dark, state.themeColor.value),
          themeMode: state.themeMode.value,
          home: const _Root(),
        ),
      ),
    );
  }
}

/// The setup wizard until a VPN worker is set up, then the home page.
class _Root extends StatelessWidget {
  const _Root();

  @override
  Widget build(BuildContext context) {
    final needsSetup = AppScope.of(context).needsSetup;
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 300),
      child: needsSetup
          ? const SetupWizard(key: ValueKey('setup'))
          : const HomePage(key: ValueKey('home')),
    );
  }
}
