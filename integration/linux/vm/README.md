# Full-device check in a disposable VM

`run-vm.sh` proves the installed product, not a build tree. It boots a stock
Fedora Cloud Base image with KVM, installs the release RPM with its real
dependencies, and runs `live_vpn.py` as the unprivileged desktop user against
the real helper and session.

    integration/linux/vm/run-vm.sh dist/bpb-<version>-linux-x86_64.rpm

Requirements: `qemu-system-x86_64` with KVM, `curl`, `ssh`, `scp`, `mkisofs`, and
a proxy if the host needs one (`BPB_VM_PROXY`, default `http://10.0.2.2:10808`).
The image is cached in `~/.cache/bpb-vm` (`BPB_VM_DIR`), so later runs skip the
download.

The Ubuntu variant installs the DEB and cold-launches the installed GUI:

    integration/linux/vm/run-vm-ubuntu.sh dist/bpb-<version>-linux-amd64.deb

It caches the cloud image in `~/.cache/bpb-vm-ubuntu`
(`BPB_VM_UBUNTU_DIR`). Neither script disables TLS verification.

## What it checks

The check starts the helper the way the app does after authentication: root with
`PKEXEC_UID` set. The helper then starts `bpb-session` as the dedicated
`bpb-session` system account and passes it the TUN descriptor. From the
unprivileged user the check proves:

1. proxy-mode state is `disconnected` before start;
2. `start` reaches `connected`;
3. the tunnel interface exists;
4. the policy rules and the tunnel table's default route are installed;
5. `resolvectl dns <if>` shows `10.10.14.2`;
6. `resolvectl default-route <if>` is `yes`;
7. `resolvectl query example.com` answers through the tunnel link;
8. HTTP to a local server is carried through the tunnel;
9. the session cgroup is marked in the `bpb_net` nftables table;
10. after `stop`: interface gone, resolver reverted, rules gone, table gone,
    `resolv.conf` back on the stub resolver.

It prints `PASS` or `FAIL` per line, then `FAILURES: none`, then the runner adds
`LIVE_VM_PASS`. The tunnel captures the SSH session's own traffic, so the check
runs detached from SSH and writes `/tmp/live_result.txt` in the guest.

## Last result

2026-11-27, Fedora 44 guest, current `bpb-1.3.1-linux-x86_64.rpm` with the
`bpb-session` sysusers account: 15 checks, all PASS, `LIVE_VM_PASS`. Guest
evidence: `resolved was pointed at the tunnel Link 3 (xray0): 10.10.14.2`,
`DNS resolves through the tunnel example.com: 198.18.26.186 -- link: xray0`,
`HTTP through the tunnel vpn-ok`. The guest install keeps TLS verification on.

2026-11-27, Ubuntu 24.04 guest, `run-vm-ubuntu.sh` with
`bpb-1.3.1-linux-amd64.deb`: DEB install, `bpb-session` account (uid 988),
package paths, and `tor --version` PASS; the installed GUI stayed alive for
25 s under Xvfb (`GUI_EXIT=124`, `UBUNTU_VM_SMOKE_PASS`). The first Ubuntu run
found a missing runtime dependency on `libGLESv2.so.2`; the package now
depends on `libgles2` (DEB) and `libglvnd-gles` (RPM).

## Limits

- The polkit authentication prompt itself is not exercised: the runner calls the
  helper directly as root, which is the state after a successful `pkexec`. The
  action is registered (`pkaction --action-id org.bpb.net.session`).
  Driving the prompt was attempted from the guest serial console: the console
  session reports `Type=tty Active=yes Seat=` (empty), and `pkexec` answers
  `Error executing command as another user: Not authorized`, because the action
  uses `allow_active=auth_admin_keep` and a session without a seat never counts
  as active. Attaching `/dev/ttyS0` to `seat0` needs a udev `seat` tag the cloud
  image does not ship. This is a headless-VM limit, not a defect in the action
  file, which `pkaction` accepts. Verifying the prompt needs a real desktop
  session on a seat.
- Only the freedom outbound is used for the traffic hop. Real VLESS, Reality, Tor
  and Psiphon servers need credentials and live endpoints.
- Per-app proxying is not implemented, so it is not checked.
