# Linux parity checklist

This table is the release gate for the Linux port. Android is the reference build.

Status values:

- **VERIFIED** exercised on Linux with automated checks covering the claimed behavior.
- **PARTIAL** exercised in part (for example, socket protocol or a single-OS fixture), with remaining gaps listed in Evidence.
- **UNVERIFIED** implemented, but no Linux run has exercised it yet. Not a pass.
- **NOT PORTED** absent, with the reason.

Update a row only together with the check that proves it. A build passing, a window
opening, or a unit test replacing a run does not move a row to VERIFIED.

| Feature | Android reference | Linux implementation | Status | Evidence |
| --- | --- | --- | --- | --- |
| App window and theme | `lib/main.dart`, `lib/ui/theme.dart` | Same Flutter UI, GTK runner | PARTIAL | Staged bundle and installed DEB stayed alive for 25 s under Xvfb (`integration/linux/gui_smoke.sh`, Ubuntu 24.04 VM); UI rendering and theme switching are not asserted |
| Proxy-only mode | `AppMode.proxy` mixed inbound | `bpb-session` mixed inbound, no TUN | VERIFIED | `TestProxyE2E` (`core/cmd/bpb-session`), `TestSessionProxy` (`integration/linux`), and `adapter_test.dart` pass TCP, UDP, and HTTP through Xray with a freedom outbound; live endpoints unverified |
| Session lifecycle | `BpbVpnService` start/stop | `bpb-session` over a private Unix socket | VERIFIED | `TestSessionProtocol`, `TestSessionProxy`, and `adapter_test.dart` verify startup, client EOF shutdown, and listener cleanup |
| Full-device tunnel | `BpbVpnService` TUN + routes | `bpb-net` creates the TUN, passes the descriptor, `netcfg` policy routing | PARTIAL | Fedora 44 VM with the current RPM and the `bpb-session` sysusers account: 15/15 guest checks PASS, `LIVE_VM_PASS` (TUN, rules, `resolvectl`, DNS, HTTP, nftables, rollback), `bpb-net` started directly as root. `pkexec`, Ubuntu TUN, and live endpoints remain unverified |
| Per-app include/exclude | `VpnService.Builder` allow/disallow | Rejected by `manager.Start` and the helper | NOT PORTED | Output marks run after the route lookup, so split tunneling cannot be correct; `manager_test.go` verifies rejection |
| System DNS through the tunnel | `TUN_DNS` in the VpnService builder | `resolvectl` points `systemd-resolved` at 10.10.14.2 on `xray0`; Xray hijacks port 53 from the tun inbound | PARTIAL | Fedora 44 VM fixture only: `resolvectl` set 10.10.14.2, answered `resolvectl query example.com` on `xray0`, and reverted on stop. Non-`systemd-resolved` hosts skip capture; explicit start error for unsafe system-resolver VPN configs and visible `dnsWarning` are pending runtime and helper alignment |
| VLESS, WARP, MASQUE, SSH, Serverless profiles | `lib/services/xray_config.dart` | Same Dart config builders, unchanged | UNVERIFIED | Shared code, no Linux connection run |
| Tor exit and setup Tor | `TorExit.kt`, `SetupTor.kt` | `core/cmd/bpb-session/exit_tor.go`, `setup_tor.go` | UNVERIFIED | `torrc` and bridge unit tests pass; no live Tor bootstrap |
| Psiphon exit | `PsiphonExit.kt` | `core/cmd/bpb-session/exit_psiphon.go` | UNVERIFIED | Config unit tests pass; no live tunnel |
| SSH exit | `CoreManager` SSH wiring | `core/ssh` started inside the session | UNVERIFIED | `core/ssh` unit tests pass; no live SSH tunnel run |
| Browser dialer | `BrowserDialer.kt` | Session starts Xray's dialer, Flutter opens it | UNVERIFIED | No Linux run |
| Cloudflare IP and endpoint scanner | `MainActivity` scanner methods | `scannerStart/Pause/Resume/Stop` over the socket | UNVERIFIED | Unit tests in `core/scanner` and method presence in `TestSessionProxy`; no live scan through the app |
| ECH gateway | `startEchGateway` | `xray.StartEchGateway` in the session | UNVERIFIED | No Linux run |
| DNS check | `checkDns` | `xray.CheckDNSJSON` in the session | UNVERIFIED | Invalid request returns `{"ok":false}` in `server_test.go`; no live check |
| Logs, log sizes, clear | `CoreLog.kt` | `core/cmd/bpb-session/logs.go` | PARTIAL | Tail, sizes, and clear pass in `logs_test.go` and `server_test.go`; UI flow unverified |
| Traffic counters | `TrafficMeter.kt` | Session ticker over Xray stats | UNVERIFIED | `TestSessionVPNProxyStartStop` checks key presence while idle; `integration/linux/README.md` observed zero outbound bytes during freedom-outbound echo traffic |
| Geo assets update | `saveGeoAssets` | Session verifies each SHA-256 before writing | PARTIAL | `assets_test.go` and `server_test.go` verify checksum rejection and writes; live download and UI flow unverified |
| MITM CA file handling | `MitmCa.kt` | Session saves, checks, and exports the public certificate | PARTIAL | `server_test.go` verifies save, exists, and export path; Domain Fronting connections unverified |
| CA trust install in the desktop trust store | Android certificate install intent | Open: desktop path unverified | UNVERIFIED | No run against a desktop trust store |
| File pick, save, share | Android intents | GTK dialogs plus session file methods | UNVERIFIED | No GTK dialog run |
| Open URL | Android intent | `DesktopChannel.openUrl` | UNVERIFIED | No run |
| QR input | `mobile_scanner` | `ffmpeg` frame grab plus `zbarimg` | UNVERIFIED | Unit tests with a fake runner in `test/linux_qr_test.dart` only |
| Installed applications list | `PackageManager` | `.desktop` entries in `desktop_apps.dart` | UNVERIFIED | Parser unit tests in `test/desktop_apps_test.dart` only |
| System proxy toggle | Android per-network proxy | `gsettings` on GNOME, saved and restored | UNVERIFIED | Unit tests with a fake runner in `test/system_proxy_test.dart` only |
| Update check | APK assets in the GitHub release | RPM and DEB assets in the same release | UNVERIFIED | Unit tests in `test/updates_test.dart` only; no release with Linux assets exists |
| polkit authentication prompt | Android VPN permission dialog | polkit action `org.bpb.net.session` with `auth_admin_keep` | UNVERIFIED | Policy file and path checked; interactive prompt cannot run in a headless VM because the console session has no seat |
| Connect or Disconnect desktop action | Quick Settings tile | `.desktop` action with `--toggle` | UNVERIFIED | Not launched on a desktop; single-instance GTK forwarding is pending |
| Setup wizard Cloudflare deploy | `cloudflare_api.dart`, bundled Worker | Same Dart code, Worker bundled | UNVERIFIED | Needs a Cloudflare account |
| Package install, upgrade, remove | APK install | RPM and DEB built by `scripts/package_linux.sh` | PARTIAL | `TestPackageContent` checks layout, metadata, and assets. The RPM installed in a Fedora 44 VM and passed the 15-check live VPN run; the DEB installed in an Ubuntu 24.04 VM and the installed GUI stayed alive under Xvfb. Upgrade and removal remain unverified |
