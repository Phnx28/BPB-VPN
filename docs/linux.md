# BPB on Linux

> **Status: experimental and unverified.** The RPM and DEB build from source, the
> package layout is checked, and the app starts in disposable Fedora 44 and
> Ubuntu 24.04 guests. A freedom-outbound TUN ran through the full helper/session
> path in a Fedora 44 VM. Real VLESS, Tor and Psiphon endpoints, per-app routing,
> and the polkit prompt have **not** been verified on a real desktop. Treat this
> port as a preview. Do not rely on it for privacy or anonymity yet.

The Linux build uses the same Flutter UI as Android. A sibling process, `bpb-session`,
owns the network core (Xray, Tor, Psiphon, SSH, scanner, geo and CA files) and speaks
NDJSON over a private Unix socket. Flutter owns the desktop parts: file dialogs, opening
links, notifications, installed applications, update checks, the optional system proxy,
QR input and the desktop entry.

Targets: Fedora 44 x86_64 and Ubuntu 24.04+ x86_64. The Flutter bundle is built on
Ubuntu 24.04 so one binary runs on both. Builds made elsewhere work when their glibc
floor is at or below 2.39; the bundle staged from Fedora 44 needs glibc 2.38, so it is
still valid for 24.04 and not for 22.04.

## Install

Fedora 44:

```sh
sudo dnf install ./bpb-<version>-linux-x86_64.rpm
```

Ubuntu:

```sh
sudo apt install ./bpb-<version>-linux-amd64.deb
```

Package contents:

| Path | Purpose |
| --- | --- |
| `/usr/bin/bpb` | symlink to the Flutter bundle |
| `/usr/lib/bpb/bpb` | Flutter app |
| `/usr/lib/bpb/bpb-session` | unprivileged network core, fixed root-owned path |
| `/usr/lib/bpb/data/bpb` | Tor, Psiphon, geo, worker and config assets |
| `/usr/libexec/bpb-net` | root helper, started through polkit for VPN mode |
| `/usr/share/polkit-1/actions/org.bpb.net.policy` | polkit action `org.bpb.net.session` |
| `/usr/lib/sysusers.d/bpb-session.conf` | `systemd-sysusers` definition for the `bpb-session` system account |
| `/usr/share/applications/com.bpb.bpb.desktop` | launcher and "Connect or Disconnect" action |

The package installs no service and changes no route at install time. RPM `%pre` and DEB
`postinst` run `systemd-sysusers` to provision the `bpb-session` account. The first VPN
connection asks for administrator authentication through polkit. Proxy mode needs no
privilege.

## Privilege model

1. The app creates a private socket directory (mode 0700) under `$XDG_RUNTIME_DIR/bpb`.
2. Proxy mode: the app starts `/usr/lib/bpb/bpb-session --socket PATH --assets DIR` as
   the desktop user. No root is involved.
3. VPN mode: the app runs `pkexec /usr/libexec/bpb-net --socket PATH --assets DIR`.
   `bpb-net` requires `PKEXEC_UID` and checks that the socket directory belongs to that
   user and is 0700. It accepts only the fixed `/usr/lib/bpb/bpb-session`, which must be
   root-owned and not group/world writable.
4. `bpb-net` creates the app's socket and starts the fixed `/usr/lib/bpb/bpb-session`
   as the dedicated unprivileged system account `bpb-session` (dynamically allocated
   non-root UID and GID from `systemd-sysusers`, home `/var/lib/bpb`, shell
   `/usr/sbin/nologin`), never as root and never as the desktop user. There is no
   fallback to `nobody`. If the account is missing, `bpb-net` refuses to start. The
   session receives a private mode-0700 data directory at `/var/lib/bpb/<uid>` owned by
   `bpb-session` and asks the helper over a socketpair for a TUN descriptor, policy
   routes, and nftables marks. A uid policy rule sends the session's own traffic to the
   main table before the tunnel rule, so Xray's outbound sockets cannot loop back into
   the TUN. The session, Xray, Tor, and Psiphon all stay unprivileged.
5. Closing the app closes the socket. The session exits, the helper rolls back the
   routes and nftables table, and the tunnel stops.

If upgrading from an older build where `bpb-session` ran as `nobody`, `bpb-net` leaves
the existing `/var/lib/bpb/<uid>` directory untouched and refuses to start instead of
running a recursive `chown`. Move it aside (`sudo mv /var/lib/bpb/<uid> /var/lib/bpb/<uid>.legacy`),
reconnect so a fresh directory is created, and restore only files you trust.

The helper never accepts a binary path, a command, or an environment from the caller.
`LD_PRELOAD` and the rest of the caller's environment are not forwarded.

## Socket protocol

One JSON object per line in each direction.

Request:

```json
{"id":1,"method":"start","args":{"config":"{...}","remark":"Worker","mtu":1500}}
```

Response:

```json
{"id":1,"result":null}
{"id":1,"error":"host key changed"}
```

Events:

```json
{"event":"state","data":{"state":"connected","error":null,"connectedAt":1760000000000,"detail":null}}
{"event":"scanner","data":"{\"type\":\"results\",\"results\":[...]}"}
```

`data` is the same payload the Android channels send. Scanner data may be a JSON string
(the Android channel's shape) or an object.

Methods the Flutter bridge calls. Arguments match the Android `bpb/core` channel unless
noted. Client-only methods (file dialogs, `openUrl`, `installedApps`, `appInfo`,
`prepare`, notifications) never reach the socket.

| Method | Args | Result |
| --- | --- | --- |
| `start` | Android `start` arguments; `config` and `psiphonConfig` are JSON strings | null |
| `stop` | `{}` | null |
| `trafficStats` | `{}` | `{proxyUp, proxyDown, proxyUpTotal, proxyDownTotal}` |
| `measureDelay` | `{}` or `{url}` | milliseconds |
| `getMyIp` | `{url}` | `{ip, country_code, organization_name}` |
| `sshHostKey` | `{}` | `SHA256:...` or `""` |
| `readLog` | `{log}` | tail of the log |
| `logSizes` | `{}` | `{xray, tor, psiphon}` byte counts |
| `clearLog` | `{}` | null |
| `versions` | `{}` | `{xray, psiphon, tor}` |
| `saveGeoAssets` | `{files:{name:{data:base64, sha256}}}` | null |
| `mitmCaExists` | `{}` | bool |
| `saveMitmCa` | `{cert, key}` | null |
| `installMitmCa` | `{}` | path of the exported certificate, or null |
| `startSetupTor` | `{bridges}` | HTTP proxy port |
| `setupTorStatus` | `{}` | `{progress, running, error}` |
| `stopSetupTor` | `{}` | null |
| `startEchGateway` | `{}` | null |
| `checkDns` | `{request}` (JSON string) | `{ok, latency}` or a JSON string of it |
| `scannerStart` | `{config}` (JSON string) | `""` on success, else the error |
| `scannerPause`, `scannerResume`, `scannerStop` | `{}` | `""` on success, else the error |

`bpb-session` must stop when its socket peer disconnects. The app relies on that to end
the tunnel when it exits and to clean up after a crash.

## Runtime assets

`bpb-session --assets DIR` receives a directory prepared by
`scripts/prepare_linux_assets.sh`:

| File | Source |
| --- | --- |
| `tor`, `lyrebird` | Tor Project expert bundle 16.0.3 (SHA-256 pinned) |
| `libevent-2.1.so.7`, `libssl.so.3`, `libcrypto.so.3` | the same bundle; tor's RPATH is `$ORIGIN` |
| `tor_geoip`, `tor_geoip6` | the same bundle |
| `tor_pt_config.json` | the same bundle |
| `psiphon` | built from `psiphon/` for linux/amd64 |
| `psiphon_config.json` | `android/app/src/main/assets/psiphon_config.json` |
| `geoip.dat`, `geosite.dat` | Chocolate4U Iran v2ray rules (`scripts/fetch_geo.sh`, single-release fetch checked against co-hosted `.sha256sum`; upstream prunes older tags after about a week) |
| `worker.min.js` | minified `worker/worker.js` |
| `LICENSE`, `VERSION` | repository files |

The package places this directory at `/usr/lib/bpb/data/bpb`. The app passes it as
`--assets`. For a proxy-mode development run, `BPB_ASSETS` overrides the lookup and
`BPB_SESSION` overrides the binary path; the installed VPN helper (`bpb-net`) requires
the packaged `/usr/lib/bpb/bpb-session` binary and `/usr/lib/bpb/data/bpb` directory.
Lookup order for the proxy-mode binary is `$BPB_SESSION`, a sibling of the app
executable, then `/usr/lib/bpb/bpb-session`. Lookup order for assets is `$BPB_ASSETS`,
`<exe dir>/data/bpb`, `/usr/lib/bpb/data/bpb`, and `/usr/share/bpb`.

`scripts/fetch_geo.sh` resolves one release tag from `releases/latest` (or uses
`BPB_GEO_TAG` when set) and verifies each `.dat` file against its co-hosted
`.sha256sum` file. Co-hosted checksums detect transfer corruption and cross-release
mismatches within one invocation, not independent cryptographic authentication or
durable pinning across weeks.

## Desktop features

| Feature | Linux implementation |
| --- | --- |
| Import and export settings | GTK file dialogs in the runner (`bpb/desktop` channel) |
| Share settings | Save-as dialog plus a notification (desktops have no share sheet) |
| Open links | `GAppInfo` default handler |
| Notifications | `GNotification` on connect, disconnect, and save |
| Installed apps | `.desktop` entries from `XDG_DATA_HOME` and `XDG_DATA_DIRS`, with PNG icons |
| Updates | GitHub release asset `-linux-x86_64.rpm` or `-linux-amd64.deb` for the running distro |
| System proxy (optional) | GNOME `gsettings` proxy keys, restored on disconnect and after a crash |
| QR code | Webcam frame through `ffmpeg` or a chosen image, decoded by `zbarimg` |
| Quick toggle | Desktop entry action `bpb --toggle` (planned to forward to a running instance; unverified on desktop) |
| DNS, geo, CA, logs, scanner | provided by `bpb-session` |

Optional packages: `zbar` (Fedora) or `zbar-tools` (Debian) for QR decoding, and `ffmpeg`
for webcam capture. GNOME-based desktops honor the system proxy setting. Other desktops
keep their own proxy settings, while the app still provides the local SOCKS and HTTP
proxy on port 10818.

## Build

Prerequisites: the pinned Flutter 3.47.7, Go 1.27, Node.js, clang, cmake,
ninja-build, pkg-config, patchelf, and GTK 3 and libsecret development files.
`scripts/fetch_flutter.sh` uses Google storage first and falls back to the NJU
mirror; set `FLUTTER_MIRROR` to use another byte-identical copy.

```sh
scripts/fetch_flutter.sh          # pinned SDK, SHA-256 checked
export PATH="$PWD/.flutter/bin:$PATH"
scripts/fetch_tor_bridges.sh      # setup wizard bridges (assets/tor/bridges.json)
scripts/fetch_geo.sh              # routing assets for Flutter tests (android/app/src/main/assets)
scripts/prepare_linux_assets.sh   # Tor, Psiphon, geo, worker into build/linux/assets
bash scripts/build_linux.sh
bash scripts/check_linux_stage.sh
```

`build_linux.sh` builds Flutter, `linux/network/cmd/bpb-net`, and
`core/cmd/bpb-session`, then stages the package tree in `build/linux/stage`. It fails if
the bundle or either Go binary is missing or is a placeholder.

Packages:

```sh
bash scripts/package_linux.sh --rpm   # Fedora 44
bash scripts/package_linux.sh --deb   # Ubuntu 24.04+
```

The update checker expects the release assets `bpb-<version>-linux-x86_64.rpm` and
`bpb-<version>-linux-amd64.deb`.

## Tests

Populate the generated test assets (`assets/tor/bridges.json` and
`android/app/src/main/assets/{geoip.dat,geosite.dat}`) before running Flutter tests. Use a
short `TMPDIR` such as `/var/tmp` for Go tests so Unix socket paths stay within kernel
limits.

```sh
scripts/fetch_tor_bridges.sh
scripts/fetch_geo.sh
flutter pub get --enforce-lockfile
flutter analyze --no-pub
flutter test --no-pub
(cd core && go run ./scanner/cmd/normalize_scanner_cidrs --check ../assets/scanner)
(cd core && TMPDIR=/var/tmp go test -count=1 ./...)
(cd linux/network && go test -count=1 ./...)
bash scripts/check_linux_stage.sh
integration/linux/run.sh
```

To also run package content and disposable container checks against a built package, set
`BPB_PACKAGE`:

```sh
BPB_PACKAGE=dist/bpb-<version>-linux-x86_64.rpm integration/linux/run.sh
integration/linux/vm/run-vm.sh dist/bpb-<version>-linux-x86_64.rpm
integration/linux/vm/run-vm-ubuntu.sh dist/bpb-<version>-linux-amd64.deb
```

The VM scripts boot cached cloud images with KVM, install the package inside the
guest, and never install on the host. The Fedora VM runs the full helper/session
TUN check. The Ubuntu VM installs the DEB and launches the installed GUI under
Xvfb. Both keep TLS verification on.

`test/session_channel_test.dart` exercises the NDJSON transport against a real Unix
socket. `test/desktop_apps_test.dart`, `test/system_proxy_test.dart`,
`test/linux_qr_test.dart`, and `test/updates_test.dart` cover the desktop integrations.
`integration/linux/run.sh` runs `TestSessionProxy`, the existing Go suites,
`run_adapter.sh`, stage layout checks, and `gui_smoke.sh` (skipping package or stage
checks when those outputs are absent).

In CI (`.github/workflows/linux.yml`), `test` runs the Go and Flutter checks, `build`
stages the bundle, runs `TestSessionProxy`, `run_adapter.sh`, and a headless cold launch
of `bpb` under Xvfb, and `rpm` and `deb` verify package content, container install,
`probe`, headless launch, and package removal.

## Known gaps

- **Polkit prompt not exercised.** The VM check calls the helper directly as root, which
  is the state after authentication. The policy file is checked, and `pkaction` registers
  the action in the VM, but the interactive prompt has not been driven.
- **Real servers still unverified.** No live VLESS, Reality, Tor, or Psiphon endpoint has
  been exercised. The Fedora 44 VM check uses the freedom outbound. Per-app routing is not
  implemented. Disposable Fedora 44 and Ubuntu 24.04 VMs prove package installation,
  binary presence, and cold GUI startup; the Fedora VM also carries a freedom-outbound
  TUN through the full helper/session path.
- **System DNS capture depends on systemd-resolved.** In the Fedora 44 VM fixture,
  `bpb-net` points `systemd-resolved` at `10.10.14.2` on `xray0` (`resolvectl dns`,
  `domain ~.`, `default-route yes`) and reverts it on disconnect, while Xray hijacks port
  53 from the TUN inbound. On a machine without `systemd-resolved`, capture is skipped,
  the session logs "DNS is not captured", and DNS can leave the physical link. Only that
  single-OS VM fixture has been exercised. Pending alignment: explicit start rejection for
  unsafe system-resolver VPN profiles and visible `dnsWarning` state are in progress.
- **VPN mode needs nftables, polkit, and cgroup v2.** `bpb-net` marks the session scope
  and installs policy rules. Non-systemd desktops are not supported.
- **Per-app proxying is not implemented on Linux.** The session rejects `include` and
  `exclude` with "per-app routing is not supported by the Linux backend", because output
  marks are evaluated after the route lookup. Android keeps the feature. Use full-device
  VPN or proxy mode instead.
- The system proxy is best effort, and only GNOME-compatible desktops read `gsettings`.
- The update flow opens the package download in the browser. It does not install it.
- Quick toggle is planned to open or toggle the running window via `bpb --toggle`, and
  single-instance GTK forwarding is pending verification on a real desktop. There is no
  tray icon, so closing the window disconnects.
- Webcam QR scanning needs `ffmpeg` and `zbar`. Without them you can choose an image with
  `zbar` installed or paste the link.
- Packages are `x86_64` only. ARM builds need a Flutter Linux ARM engine and a native
  `bpb-session` build.
