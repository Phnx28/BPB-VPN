# Linux acceptance harness

This directory owns rerunnable verification for the Linux port. It does not
change product source, packaging or docs. It never installs anything on the
host, never touches host systemd or network configuration, and never accepts a
fixture as release evidence.

## What the harness proves

The probe follows the real data path:

1. Build `core/cmd/bpb-session` from the current source.
2. Run it as an unprivileged user through its private NDJSON Unix socket.
3. Confirm VPN mode is refused when there is no `bpb-net` parent.
4. Read every request name out of `lib/services/desktop/linux_bridge.dart` and
   send each one. Any answer counts except "unknown method": a method the
   session dropped is a failure here, so the two sides cannot drift apart.
5. Start proxy mode with a real Xray SOCKS inbound and a freedom outbound.
6. Send one TCP payload and one UDP datagram through SOCKS to local echo
   servers. Compare every echoed byte.
7. Close the client side. Confirm the process exits 0, the Unix socket is gone,
   the TCP listener refuses connections, and the UDP relay is silent.
8. Drive the same binary through the real `LinuxSession` Dart adapter from a
   cold start, then stop it and confirm the listener closes. Start a second
   adapter with no explicit paths to prove the `BPB_SESSION`/`BPB_ASSETS`
   lookup the GUI uses.

The package checks use a real `.rpm` or `.deb` only. They validate the package
contents without executing them, then install the package in a disposable
container and run the same probe against the installed `bpb-session`.

## Verified in this environment

| Check | Result | Evidence |
| --- | --- | --- |
| `session_proxy` | PASS | Real binary built from `core/cmd/bpb-session`, sha256 `4ff2186b09e05b5efa328c52f0ba8af8234283f5119369015891383d95d5dcfb`; TCP and UDP echo both 24 bytes; exit 0; socket removed; listener closed |
| `existing_go_tests` | PASS | `core/...` and `linux/network/...` Go suites, including `bpb-session`, `bpb-net` supervisor and `netcfg` unit tests |
| `runtime_adapter` | PASS | Real `LinuxSession` + real binary: `ADAPTER_PASS state=connected tcp=28 udp=28`, then `ADAPTER_DISCOVERY_PASS` through `BPB_SESSION`/`BPB_ASSETS`; stop closed the listener |
| protocol surface | PASS | 23 request names scanned from `linux_bridge.dart`; every one is answered, `unknownMethods` is empty |
| `package_content` | SKIP | `BPB_PACKAGE` is unset; no real release package exists in this tree |
| `container_install` | SKIP | `BPB_PACKAGE` is unset; no real release package exists in this tree |
| `stage_layout` | SKIP | `build/linux/stage` is absent |
| `gui_cold_launch` | SKIP | `build/linux/stage` is absent |

The adapter check ran with Dart 3.12 from the local
`ghcr.io/cirruslabs/flutter:stable` image. `linux_session.dart` and
`session_channel.dart` import no Flutter package, so the older SDK exercises
the same adapter code. The pinned 3.13.5 SDK was unavailable.

The harness was checked against the quarantined pre-port packages in
`build/quarantine/pre-port-dist/`. Both fail `package_content` with concrete
errors: a 10 or 14 byte `bpb`, 2 byte assets, no `bpb-session`, no Flutter
libraries, no `tor_geoip`, and a stale desktop entry. The install check refuses
that directory outright. That is a negative control, not release success.

The existing Go suites also pass from a short temporary directory:

```sh
(cd core && GOTOOLCHAIN=go1.27.0 go test ./...)
(cd linux/network && GOTOOLCHAIN=go1.27.0 go test ./...)
```

Use `/var/tmp` or another short `TMPDIR` for these suites. A long
repository-local `TMPDIR` makes the `bpb-session` Unix socket tests fail with
`bind: invalid argument`; that is a test-path limit, not a product failure.
The Flutter suites were not run because the pinned SDK is unavailable.

## Not verified here and why

- **GUI cold launch.** No stage exists. The pinned Flutter SDK is
  `3.47.7` (`scripts/fetch_flutter.sh`); its download URL returned HTTP 403 in
  this environment. The local `ghcr.io/cirruslabs/flutter:stable` image has
  Flutter 3.44.0 with Dart 3.12.0, but `pubspec.yaml` requires
  `sdk: ^3.13.5`. No host `clang` is installed. Fix: use an available pinned
  SDK that satisfies the pubspec, then rerun `scripts/build_linux.sh` and this
  harness.
- **Installed package traffic and package-manager checks.** No real `.rpm` or
  `.deb` exists. The old packages were moved to quarantine and are refused by
  the container check. Fix: build a real package on CI or a host with Flutter,
  then run `BPB_PACKAGE=... integration/linux/run.sh`.
- **VPN/TUN mode, polkit, route and per-app cleanup.** These need a root helper
  and a disposable VM or namespace. The harness deliberately runs unprivileged
  and does not call `sudo`, `pkexec` or `systemd`.
- **Tor, Psiphon, SSH exits, real DNS/ECH, scanner, system proxy, QR, update
  flow.** These need network access, real credentials, a desktop session or
  optional tools. They are outside this offline acceptance set.
- **Package signatures.** The available packages are unsigned and are not used.

## Commands

```sh
integration/linux/run.sh

# With a real package built by CI or scripts/package_linux.sh:
BPB_PACKAGE=/path/to/bpb-<version>-linux-x86_64.rpm integration/linux/run.sh
BPB_PACKAGE=/path/to/bpb-<version>-linux-amd64.deb integration/linux/run.sh

# Individual checks:
(cd integration/linux && go test -count=1 -v -run TestSessionProxy ./...)
(cd integration/linux && BPB_PACKAGE=... go test -count=1 -v -run TestPackageContent ./...)
(cd integration/linux && BPB_PACKAGE=... go test -count=1 -v -run TestInstalledPackage ./...)
integration/linux/run_adapter.sh
integration/linux/gui_smoke.sh
```

`run.sh` exits nonzero when any check fails. A skip is printed and is not
counted as a pass. Logs go to `integration/linux/.work/logs/` and are ignored by
git.

`BPB_ASSETS` may point at another real asset directory (for example,
`build/linux/stage/usr/lib/bpb/data/bpb`). The default is
`build/linux/assets`. If that directory is absent, the proxy and package content
checks skip because they cannot compare the packaged assets with the real ones.
The package content check also verifies RPM/DEB dependency metadata,
`/usr/lib/sysusers.d/bpb-session.conf`, RPM `%pre` and DEB `postinst` sysusers
provisioning, and rejects `/usr/libexec/bpb-session`, `/usr/lib/bpb/lib/libdartjni.so`,
and `libjvm.so`.
The install check refuses `build/quarantine/` and runs the full content
validation before it starts a container. A package that fails content validation
is never installed, even when it sits in `dist/`.

## Safety rules in the harness

- `probe.Run` fails if the effective user is root.
- The host test builds into `.work` and runs no privileged command.
- The container test uses `podman run --rm`, read-only package and repo mounts,
  no `--privileged`, no host network setup and no host systemd.
- The package contents are validated first. Only a package that passes is
  installed, and then only inside the disposable container.
- The adapter script stages `adapter_test.dart` with a minimal isolated
  `package_config.json` in a temporary directory so it never depends on or
  modifies the repository's `.dart_tool/`.
- The GUI smoke sets `HOME`, `XDG_*` and `GSETTINGS_BACKEND=memory` to an
  isolated temporary tree and launches `bpb` without `--toggle`.
- The harness removes temporary directories and never edits product files.

## Observed note

With the freedom outbound in this probe, Xray's inbound counters were nonzero
while `trafficStats` reported zero outbound bytes. The probe does not use that
metric as evidence. If real proxy mode shows zero traffic in the app, inspect
`core/xray/xray.go` `OutboundTraffic` and the outbound's splice accounting
before changing the app.
