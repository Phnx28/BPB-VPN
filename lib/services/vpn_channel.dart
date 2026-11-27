import 'dart:convert';

import 'package:bpb/services/my_ip.dart';
import 'package:flutter/foundation.dart';

import '../models/settings.dart';
import 'package:flutter/services.dart';

import 'mitm_ca.dart';

enum VpnStatus { disconnected, connecting, connected, disconnecting }

class VpnStateEvent {
  final VpnStatus status;
  final String? error;
  final DateTime? connectedAt;

  /// What the Psiphon / Tor exit is doing ("Tor 45% · Loading relay descriptors",
  /// "Psiphon reconnecting…"); null otherwise.
  final String? detail;

  /// A non-fatal warning about the current connection attempt, e.g. Linux could not
  /// capture the system DNS resolver. Null when there is nothing to show.
  final String? dnsWarning;
  const VpnStateEvent(
    this.status,
    this.error,
    this.connectedAt,
    this.detail, {
    this.dnsWarning,
  });
}

class InstalledApp {
  final String packageName;
  final String label;
  final bool isSystem;
  final Uint8List? icon;
  const InstalledApp(this.packageName, this.label, this.isSystem, this.icon);
}

/// The core bridge the app talks to. Android uses the platform channels below; the Linux
/// desktop build sets [VpnChannel.backend] to its own implementation (bpb-session over a
/// Unix socket, see services/desktop).
abstract class VpnBackend {
  Stream<VpnStateEvent> get states;
  Future<bool> get supportsAppendHttpProxy;
  Future<bool> prepare({bool vpn = true});
  Future<void> start({
    required Map<String, dynamic> config,
    required String remark,
    required String perAppMode,
    required List<String> apps,
    required int mtu,
    int localProxyPort = DeviceSettings.defaultLocalProxyPort,
    bool appendHttpProxy = false,
    bool proxyOnly = false,
    String? exit,
    bool exitDirect = false,
    String exitRegion = '',
    String? torBridge,
    List<String> torCustomBridges = const [],
    Map<String, dynamic>? psiphonConfig,
    String? sshConfig,
    bool browserDialer = false,
    bool verifyConnection = false,
  });
  Future<({bool ok, double? latency})> checkDns(Map<String, dynamic> request);
  Future<String> readLog({String log = 'xray'});
  Future<Map<String, int>> logSizes();
  Future<void> clearLog();
  Future<void> shareFile({
    required String name,
    required String content,
    String title = 'Share',
  });
  Future<String?> saveFile({required String name, required String content});
  Future<({String name, String content})?> pickFile();
  Future<void> stop();
  Future<int> startSetupTor(List<String> bridges);
  Future<({int progress, bool running, String? error})> setupTorStatus();
  Future<void> stopSetupTor();
  Future<void> startEchGateway();
  Future<bool> openUrl(String url);
  Future<bool> mitmCaExists();
  Future<void> saveMitmCa(MitmCa ca);
  Future<String?> installMitmCa();
  Future<void> saveGeoAssets(
    Map<String, ({Uint8List data, String sha256})> files,
  );
  Future<({String xray, String psiphon, String tor})> versions();
  Future<({String version, List<String> abis})> appInfo();
  Future<int> measureDelay();
  Future<({String ip, String? isp})?> getMyIp(String url);
  Future<String> sshHostKey();
  Future<({int up, int down, int totalUp, int totalDown})> traffic();
  Future<List<InstalledApp>> installedApps();
}

/// Bridge to the Android VPN service and BPB core (see MainActivity.kt), or to the desktop
/// backend when one is installed ([backend]).
class VpnChannel {
  static const _methods = MethodChannel('bpb/core');
  static const _events = EventChannel('bpb/state');
  static Future<bool>? _supportsAppendHttpProxy;

  /// Set by the Linux entrypoint; null keeps the Android platform channels.
  static VpnBackend? backend;

  static Future<bool> get supportsAppendHttpProxy {
    if (backend != null) return backend!.supportsAppendHttpProxy;
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      return Future.value(false);
    }
    return _supportsAppendHttpProxy ??= _methods
        .invokeMethod<bool>('supportsAppendHttpProxy')
        .then((supported) => supported ?? false);
  }

  static Stream<VpnStateEvent> get states {
    if (backend != null) return backend!.states;
    return _events.receiveBroadcastStream().map((e) {
      final map = Map<String, dynamic>.from(e as Map);
      final at = (map['connectedAt'] as num?)?.toInt() ?? 0;
      return VpnStateEvent(
        VpnStatus.values.byName(map['state'] as String),
        map['error'] as String?,
        at > 0 ? DateTime.fromMillisecondsSinceEpoch(at) : null,
        map['detail'] as String?,
        dnsWarning: map['dnsWarning'] as String?,
      );
    });
  }

  /// Asks for VPN permission if needed; true when granted.
  /// Asks for notification permission and, when [vpn], the VPN permission.
  static Future<bool> prepare({bool vpn = true}) async {
    if (backend != null) return backend!.prepare(vpn: vpn);
    return await _methods.invokeMethod<bool>('prepare', {'vpn': vpn}) ?? false;
  }

  static Future<void> start({
    required Map<String, dynamic> config,
    required String remark,
    required String perAppMode,
    required List<String> apps,
    required int mtu,
    int localProxyPort = DeviceSettings.defaultLocalProxyPort,
    bool appendHttpProxy = false,
    bool proxyOnly = false,
    String? exit,
    bool exitDirect = false,
    String exitRegion = '',
    String? torBridge,
    List<String> torCustomBridges = const [],
    Map<String, dynamic>? psiphonConfig,
    String? sshConfig,
    bool browserDialer = false,
    bool verifyConnection = false,
  }) {
    if (backend != null) {
      return backend!.start(
        config: config,
        remark: remark,
        perAppMode: perAppMode,
        apps: apps,
        mtu: mtu,
        localProxyPort: localProxyPort,
        appendHttpProxy: appendHttpProxy,
        proxyOnly: proxyOnly,
        exit: exit,
        exitDirect: exitDirect,
        exitRegion: exitRegion,
        torBridge: torBridge,
        torCustomBridges: torCustomBridges,
        psiphonConfig: psiphonConfig,
        sshConfig: sshConfig,
        browserDialer: browserDialer,
        verifyConnection: verifyConnection,
      );
    }
    return _methods.invokeMethod('start', {
      'config': jsonEncode(config),
      'remark': remark,
      'perAppMode': perAppMode,
      'apps': apps,
      'mtu': mtu,
      'localProxyPort': localProxyPort,
      'appendHttpProxy': appendHttpProxy,
      'proxyOnly': proxyOnly,
      // Starts that exit process ("psiphon" / "tor"); null for none.
      'exit': exit,
      // The Psiphon / Tor type: the exit connects by itself, not through Xray's psiphon-in / tor-in.
      'exitDirect': exitDirect,
      // The exit's region; "" for the fastest.
      'exitRegion': exitRegion,
      // Tor type: direct, a built-in bridge transport, or custom (torCustomBridges).
      'torBridge': torBridge,
      'torCustomBridges': torCustomBridges,
      // Psiphon config fields for the mode, added to the app's psiphon_config.json (see PsiphonExit.kt).
      'psiphonConfig': psiphonConfig == null ? null : jsonEncode(psiphonConfig),
      'sshConfig': sshConfig,
      // Worker's Browser Dialer: Xray's WebSockets are opened by a WebView (see BrowserDialer.kt).
      'browserDialer': browserDialer,
      'verifyConnection': verifyConnection,
    });
  }

  /// Tests a DNS server through the Go networking module. Latency is the DNS lookup time;
  /// null latency means the server failed its DNS lookup or HTTP 204 validation.
  static Future<({bool ok, double? latency})> checkDns(
    Map<String, dynamic> request,
  ) async {
    if (backend != null) return backend!.checkDns(request);
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) {
      throw UnsupportedError(
        'DNS server testing is currently available on Android and Linux.',
      );
    }
    final raw = await _methods.invokeMethod<String>(
      'checkDns',
      jsonEncode(request),
    );
    if (raw == null) throw StateError('DNS test returned no result.');
    final response = Map<String, dynamic>.from(jsonDecode(raw) as Map);
    final ok = response['ok'] == true;
    final latency = response['latency'];
    return (ok: ok, latency: ok && latency is num ? latency.toDouble() : null);
  }

  /// The end of Xray's log for the current/last connection.
  static Future<String> readLog({String log = 'xray'}) async {
    if (backend != null) return backend!.readLog(log: log);
    return await _methods.invokeMethod<String>('readLog', {'log': log}) ?? '';
  }

  /// Bytes in each log ("xray", "tor", "psiphon") since the last connect.
  static Future<Map<String, int>> logSizes() async {
    if (backend != null) return backend!.logSizes();
    return (await _methods.invokeMapMethod<String, int>('logSizes')) ??
        const {};
  }

  static Future<void> clearLog() async {
    if (backend != null) return backend!.clearLog();
    return _methods.invokeMethod('clearLog');
  }

  /// Saves [content] as [name] and opens the share sheet so the user picks an app.
  static Future<void> shareFile({
    required String name,
    required String content,
    String title = 'Share',
  }) {
    if (backend != null) {
      return backend!.shareFile(name: name, content: content, title: title);
    }
    return _methods.invokeMethod('shareFile', {
      'name': name,
      'content': content,
      'title': title,
    });
  }

  /// Saves [content] as [name] in Downloads (Android 7-9: a Save-as screen). Returns where
  /// it was saved, or null if the user cancelled.
  static Future<String?> saveFile({
    required String name,
    required String content,
  }) {
    if (backend != null) return backend!.saveFile(name: name, content: content);
    return _methods.invokeMethod<String>('saveFile', {
      'name': name,
      'content': content,
    });
  }

  /// Opens the system file picker and returns the chosen file's name and text, or null if cancelled.
  static Future<({String name, String content})?> pickFile() async {
    if (backend != null) return backend!.pickFile();
    final file = await _methods.invokeMapMethod<String, String>('pickFile');
    if (file == null) return null;
    return (name: file['name'] ?? '', content: file['content'] ?? '');
  }

  static Future<void> stop() async {
    if (backend != null) return backend!.stop();
    return _methods.invokeMethod('stop');
  }

  /// Starts the setup wizard's Tor with [bridges]; returns its HTTP proxy port (SetupTor.kt).
  static Future<int> startSetupTor(List<String> bridges) async {
    if (backend != null) return backend!.startSetupTor(bridges);
    return await _methods.invokeMethod<int>('startSetupTor', {
          'bridges': bridges,
        }) ??
        0;
  }

  /// The setup wizard's Tor: bootstrap progress (0-100), whether it runs, and why it stopped.
  static Future<({int progress, bool running, String? error})>
  setupTorStatus() async {
    if (backend != null) return backend!.setupTorStatus();
    final m =
        await _methods.invokeMapMethod<String, dynamic>('setupTorStatus') ??
        const {};
    return (
      progress: (m['progress'] as int?) ?? 0,
      running: m['running'] == true,
      error: m['error'] as String?,
    );
  }

  static Future<void> stopSetupTor() async {
    if (backend != null) return backend!.stopSetupTor();
    return _methods.invokeMethod('stopSetupTor');
  }

  /// Starts the local ECH gateway (networking/), used when Cloudflare can't be reached directly.
  static Future<void> startEchGateway() async {
    if (backend != null) return backend!.startEchGateway();
    return _methods.invokeMethod('startEchGateway');
  }

  /// Opens [url] in the browser; false if nothing could handle it.
  static Future<bool> openUrl(String url) async {
    if (backend != null) return backend!.openUrl(url);
    try {
      return await _methods.invokeMethod<bool>('openUrl', {'url': url}) ??
          false;
    } on PlatformException {
      return false;
    }
  }

  /// Domain Fronting's CA files (bpb-cert.crt / .key) are in the app's private storage.
  static Future<bool> mitmCaExists() async {
    if (backend != null) return backend!.mitmCaExists();
    return await _methods.invokeMethod<bool>('mitmCaExists') ?? false;
  }

  static Future<void> saveMitmCa(MitmCa ca) async {
    if (backend != null) return backend!.saveMitmCa(ca);
    return _methods.invokeMethod('saveMitmCa', {
      'cert': ca.cert,
      'key': ca.key,
    });
  }

  /// On Linux the CA is written to a user-visible file and trusted by the desktop's own
  /// trust store only when the user installs it; this returns that file's path.
  static Future<String?> installMitmCa() async {
    if (backend != null) return backend!.installMitmCa();
    return _methods.invokeMethod<String>('installMitmCa');
  }

  /// Replaces Xray's geo files (geoip.dat, geosite.dat) with [files], each checked against its
  /// SHA-256 (hex) first: none is replaced unless all match. Xray uses them from its next start.
  static Future<void> saveGeoAssets(
    Map<String, ({Uint8List data, String sha256})> files,
  ) {
    if (backend != null) return backend!.saveGeoAssets(files);
    return _methods.invokeMethod('saveGeoAssets', {
      'files': {
        for (final e in files.entries)
          e.key: {'data': e.value.data, 'sha256': e.value.sha256},
      },
    });
  }

  /// The cores' versions, from their own reports: Xray (e.g. 26.10.21) and
  /// the Psiphon (its core's module version) and Tor ("Tor version …") binaries; empty if unknown.
  static Future<({String xray, String psiphon, String tor})> versions() async {
    if (backend != null) return backend!.versions();
    final m =
        await _methods.invokeMapMethod<String, String>('versions') ?? const {};
    return (
      xray: m['xray'] ?? '',
      psiphon: m['psiphon'] ?? '',
      tor: m['tor'] ?? '',
    );
  }

  /// The installed app's version (from pubspec.yaml) and the phone's ABIs, preferred first.
  static Future<({String version, List<String> abis})> appInfo() async {
    if (backend != null) return backend!.appInfo();
    final m =
        await _methods.invokeMapMethod<String, dynamic>('appInfo') ?? const {};
    return (
      version: '${m['version'] ?? ''}',
      abis: (m['abis'] as List? ?? const []).map((e) => '$e').toList(),
    );
  }

  /// Delay in ms through the running tunnel.
  static Future<int> measureDelay() async {
    if (backend != null) return backend!.measureDelay();
    final ms = await _methods.invokeMethod<int>('measureDelay');
    return ms ?? -1;
  }

  /// Get My IP through the running tunnel.
  static Future<({String ip, String? isp})?> getMyIp(String url) async {
    if (backend != null) return backend!.getMyIp(url);
    final geo = await _methods.invokeMapMethod<String, String>('getMyIp', {
      'url': url,
    });
    if (geo == null) return null;
    final flag = countryFlag(geo['country_code'] as String);
    final ip = geo['ip'] as String;
    final isp = geo['organization_name'];
    return (ip: '$flag $ip', isp: isp);
  }

  /// The SSH exit's server key (SHA256:…), pinned or learned on its first connection; "" if none.
  static Future<String> sshHostKey() async {
    if (backend != null) return backend!.sshHostKey();
    return await _methods.invokeMethod<String>('sshHostKey') ?? '';
  }

  /// Proxied traffic: bytes in the last second and since connecting, sampled by the
  /// VPN service (which also shows proxy and direct rates in its notification).
  static Future<({int up, int down, int totalUp, int totalDown})>
  traffic() async {
    if (backend != null) return backend!.traffic();
    final m = await _methods.invokeMapMethod<String, int>('trafficStats');
    return (
      up: m?['proxyUp'] ?? 0,
      down: m?['proxyDown'] ?? 0,
      totalUp: m?['proxyUpTotal'] ?? 0,
      totalDown: m?['proxyDownTotal'] ?? 0,
    );
  }

  static Future<List<InstalledApp>> installedApps() async {
    if (backend != null) return backend!.installedApps();
    final list =
        await _methods.invokeListMethod<Map>('installedApps') ?? const [];
    return list
        .map(
          (m) => InstalledApp(
            m['package'] as String,
            m['label'] as String,
            m['system'] as bool? ?? false,
            m['icon'] as Uint8List?,
          ),
        )
        .toList();
  }
}
