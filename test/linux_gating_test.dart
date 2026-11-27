import 'dart:io';

import 'package:bpb/models/settings.dart';
import 'package:bpb/services/xray_config.dart';
import 'package:bpb/state/app_state.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Linux refuses Domain Fronting in VPN mode and keeps proxy mode', () {
    final state = AppState()
      ..device = const DeviceSettings(
        connectionType: 'serverless',
        serverlessMode: 'domainFronting',
      );
    expect(state.mode, ConnectionMode.serverless);
    expect(state.linuxDomainFrontingError, isNotNull);
    expect(state.linuxDomainFrontingError, contains('Proxy mode'));

    state.device = state.device.updated('appMode', AppMode.proxy.name);
    expect(state.proxyMode, isTrue);
    expect(state.linuxDomainFrontingError, isNull);
  }, skip: !Platform.isLinux);
}
