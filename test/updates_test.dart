import 'dart:convert';

import 'package:bpb/services/updates.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

http.Response release(String tag) => http.Response(
  jsonEncode({
    'tag_name': tag,
    'body': 'Fixes',
    'html_url': 'https://github.com/bia-pain-bache/BPB-VPN/releases/tag/$tag',
    'assets': [
      for (final abi in ['arm64-v8a', 'armeabi-v7a', 'x86_64'])
        {
          'name': 'bpb-${tag.substring(1)}-$abi.apk',
          'browser_download_url':
              'https://github.com/x/releases/download/$tag/bpb-${tag.substring(1)}-$abi.apk',
        },
      {
        'name': 'SHA256SUMS',
        'browser_download_url': 'https://github.com/x/SHA256SUMS',
      },
    ],
  }),
  200,
);

void main() {
  _linuxSuffixTests();

  test('versions compare numerically; build numbers and pre-release tags are ignored', () {
    expect(compareVersions('1.0.10', '1.0.9'), greaterThan(0));
    expect(compareVersions('1.2.0', '1.10.0'), lessThan(0));
    expect(compareVersions('1.0.0+5', '1.0.0'), 0);
    expect(compareVersions('1.0', '1.0.0'), 0);
  });

  test(
    'a newer release: its notes, and the APK for the first ABI it has',
    () async {
      final client = MockClient((req) async {
        expect(
          req.url.toString(),
          'https://api.github.com/repos/bia-pain-bache/BPB-VPN/releases/latest',
        );
        return release('v1.1.0');
      });
      final update = await UpdateChecker(client)
          .check(installed: '1.0.0', abis: ['riscv64', 'armeabi-v7a']);
      expect(update!.version, '1.1.0');
      expect(update.notes, 'Fixes');
      expect(update.downloadUrl, endsWith('/bpb-1.1.0-armeabi-v7a.apk'));
    },
  );

  test('a Linux package is preferred when requested', () async {
    final client = MockClient((_) async {
      return http.Response(
        jsonEncode({
          'tag_name': 'v1.1.0',
          'body': '',
          'html_url': 'https://github.com/x',
          'assets': [
            {
              'name': 'bpb-1.1.0-linux-x86_64.rpm',
              'browser_download_url':
                  'https://github.com/x/bpb-1.1.0-linux-x86_64.rpm',
            },
            {
              'name': 'bpb-1.1.0-linux-amd64.deb',
              'browser_download_url':
                  'https://github.com/x/bpb-1.1.0-linux-amd64.deb',
            },
            {
              'name': 'bpb-1.1.0-arm64-v8a.apk',
              'browser_download_url':
                  'https://github.com/x/bpb-1.1.0-arm64-v8a.apk',
            },
          ],
        }),
        200,
      );
    });
    final update = await UpdateChecker(client).check(
      installed: '1.0.0',
      abis: const [],
      assetSuffixes: const ['-linux-amd64.deb'],
    );
    expect(update!.downloadUrl, endsWith('-linux-amd64.deb'));
  });

  test('no update when the latest is this version (or older)', () async {
    expect(
      await UpdateChecker(MockClient((_) async => release('v1.0.0')))
          .check(installed: '1.0.0', abis: ['arm64-v8a']),
      isNull,
    );
  });

  test('a 404 is not reported as up to date', () async {
    expect(
      UpdateChecker(MockClient((_) async => http.Response('{}', 404)))
          .check(installed: '1.0.0', abis: []),
      throwsA(
        isA<UpdateException>().having(
          (e) => e.message,
          'message',
          contains('update status is unknown'),
        ),
      ),
    );
  });
}

void _linuxSuffixTests() {
  test('the update package follows the distribution', () {
    expect(linuxUpdateSuffixes('ID=fedora\nID_LIKE="rhel centos"\n'), [
      '-linux-x86_64.rpm',
    ]);
    expect(linuxUpdateSuffixes('ID=ubuntu\nID_LIKE=debian\n'), [
      '-linux-amd64.deb',
    ]);
    expect(linuxUpdateSuffixes('ID=linuxmint\nID_LIKE=ubuntu\n'), [
      '-linux-amd64.deb',
    ]);
    expect(linuxUpdateSuffixes('ID=arch\n'), isEmpty);
    expect(linuxUpdateSuffixes('ID=alpine\nID_LIKE=\n'), isEmpty);
    expect(linuxUpdateSuffixes('ID=rocky\nID_LIKE="rhel centos"\n'), [
      '-linux-x86_64.rpm',
    ]);
  });
}
