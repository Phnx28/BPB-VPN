import 'package:bpb/services/my_ip.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('LAN interfaces include Android and Linux predictable names', () {
    // Wi-Fi first, then hotspot, then tethering/Ethernet.
    for (final name in ['wlan0', 'wlp2s0', 'wlp3s0b1']) {
      expect(lanInterfaceRank(name), 0, reason: name);
    }
    for (final name in ['swlan0', 'ap0']) {
      expect(lanInterfaceRank(name), 1, reason: name);
    }
    for (final name in [
      'eth0',
      'enp3s0',
      'eno1',
      'enx001122334455',
      'rndis0',
      'usb0',
    ]) {
      expect(lanInterfaceRank(name), 2, reason: name);
    }
    // Mobile data, the tunnel and virtual bridges are not LAN interfaces.
    for (final name in [
      'rmnet0',
      'ccmni0',
      'tun0',
      'xray0',
      'docker0',
      'virbr0',
    ]) {
      expect(lanInterfaceRank(name), isNull, reason: name);
    }
  });
}
