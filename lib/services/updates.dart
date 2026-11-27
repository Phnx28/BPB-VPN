import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:http/http.dart' as http;

/// A newer release on GitHub (see [UpdateChecker]).
class AppUpdate {
  final String version;

  /// The release notes (Markdown, shown as text).
  final String notes;

  /// The release page.
  final String pageUrl;

  /// The package for this install (Android APK, Linux RPM/DEB), or null if the release
  /// has none for this platform (then [pageUrl]).
  final String? downloadUrl;

  const AppUpdate({
    required this.version,
    required this.notes,
    required this.pageUrl,
    this.downloadUrl,
  });
}

class UpdateException implements Exception {
  final String message;
  const UpdateException(this.message);

  @override
  String toString() => message;
}

/// Checks the repository's latest release (drafts and pre-releases aren't "latest") against
/// the installed version. Releases are tagged vX.Y.Z. Android assets are APKs named
/// `bpb-X.Y.Z-<abi>.apk`; Linux assets end with `-linux-x86_64.rpm` or `-linux-amd64.deb`
/// (see scripts/package_linux.sh).
class UpdateChecker {
  static const repository = 'bia-pain-bache/BPB-VPN';
  static const _latest =
      'https://api.github.com/repos/$repository/releases/latest';

  final http.Client client;
  const UpdateChecker(this.client);

  /// The newer release, or null when [installed] is the latest. [abis]: the phone's,
  /// preferred first. [assetSuffixes]: exact filename endings to try first (Linux packages).
  Future<AppUpdate?> check({
    required String installed,
    required List<String> abis,
    List<String> assetSuffixes = const [],
  }) async {
    final http.Response res;
    try {
      res = await client
          .get(
            Uri.parse(_latest),
            headers: {'Accept': 'application/vnd.github+json'},
          )
          .timeout(const Duration(seconds: 20));
    } catch (e) {
      throw UpdateException("Can't reach GitHub: $e");
    }
    if (res.statusCode == 404) {
      throw const UpdateException(
        'GitHub returned 404. The repository may be private or have no published release; update status is unknown.',
      );
    }
    if (res.statusCode != 200) {
      throw UpdateException('GitHub answered HTTP ${res.statusCode}');
    }
    final Map<String, dynamic> json;
    try {
      json = jsonDecode(res.body) as Map<String, dynamic>;
    } catch (_) {
      throw const UpdateException('Unexpected answer from GitHub');
    }
    final version = '${json['tag_name'] ?? ''}'.replaceFirst(RegExp('^v'), '');
    if (compareVersions(version, installed) <= 0) return null;
    final assets = (json['assets'] as List? ?? const []).whereType<Map>();
    String? downloadUrl;
    for (final suffix in assetSuffixes) {
      downloadUrl = assets
          .where((a) => '${a['name']}'.endsWith(suffix))
          .map((a) => '${a['browser_download_url']}')
          .firstOrNull;
      if (downloadUrl != null) break;
    }
    if (downloadUrl == null) {
      for (final abi in abis) {
        downloadUrl = assets
            .where((a) => '${a['name']}'.endsWith('-$abi.apk'))
            .map((a) => '${a['browser_download_url']}')
            .firstOrNull;
        if (downloadUrl != null) break;
      }
    }
    return AppUpdate(
      version: version,
      notes: '${json['body'] ?? ''}'.trim(),
      pageUrl:
          '${json['html_url'] ?? 'https://github.com/$repository/releases'}',
      downloadUrl: downloadUrl,
    );
  }
}

/// The Linux package a release on this distribution and architecture should offer.
/// Empty when this system cannot install either package: then the release page is
/// the only sensible destination.
List<String> nativeUpdateSuffixes() {
  if (!Platform.isLinux || Abi.current() != Abi.linuxX64) return const [];
  try {
    return linuxUpdateSuffixes(File('/etc/os-release').readAsStringSync());
  } catch (_) {
    return const [];
  }
}

/// The package suffix for an `/etc/os-release` body. Debian derivatives take the DEB,
/// RPM distributions the RPM, and anything else (Arch, Alpine, ...) none.
List<String> linuxUpdateSuffixes(String osRelease) {
  final ids = <String>{};
  for (final line in osRelease.toLowerCase().split(RegExp(r'\r?\n'))) {
    final eq = line.indexOf('=');
    if (eq <= 0) continue;
    final key = line.substring(0, eq).trim();
    if (key != 'id' && key != 'id_like') continue;
    for (final value in line.substring(eq + 1).split(RegExp(r'[\s"]+'))) {
      if (value.isNotEmpty) ids.add(value);
    }
  }
  if (ids.any(const {'debian', 'ubuntu'}.contains)) {
    return const ['-linux-amd64.deb'];
  }
  if (ids.any(
    const {
      'fedora',
      'rhel',
      'centos',
      'rocky',
      'almalinux',
      'ol',
      'amzn',
      'opensuse',
      'suse',
      'sles',
    }.contains,
  )) {
    return const ['-linux-x86_64.rpm'];
  }
  return const [];
}

/// Compares "X.Y.Z" versions numerically (missing or non-numeric parts count as 0); anything
/// after a "+" or "-" (build number, pre-release) is ignored.
int compareVersions(String a, String b) {
  List<int> parts(String v) => v
      .split(RegExp(r'[+-]'))
      .first
      .split('.')
      .map((p) => int.tryParse(p) ?? 0)
      .toList();
  final pa = parts(a), pb = parts(b);
  for (var i = 0; i < 3; i++) {
    final x = i < pa.length ? pa[i] : 0, y = i < pb.length ? pb[i] : 0;
    if (x != y) return x.compareTo(y);
  }
  return 0;
}
