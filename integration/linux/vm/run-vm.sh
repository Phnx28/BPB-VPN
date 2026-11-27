#!/usr/bin/env bash
# Runs the full-device check in a disposable Fedora VM.
#
#   integration/linux/vm/run-vm.sh dist/bpb-<version>-linux-x86_64.rpm
#
# The VM is a stock Fedora Cloud Base image booted with KVM and a cloud-init
# seed that only adds an SSH key for the unprivileged user "test". Nothing on
# the host changes: the tunnel lives in the guest's network namespace.
#
# Why a VM: the helper needs root and drops the session to the bpb-session account, which a
# rootless container cannot do here (single uid mapping, setgroups denied).
#
# Requirements on the host: qemu-system-x86_64 with KVM, curl, ssh, scp,
# mkisofs, and network access to the image mirror (a proxy is used when
# HTTPS_PROXY is set).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
VM=${BPB_VM_DIR:-$HOME/.cache/bpb-vm}
PORT=${BPB_VM_PORT:-2222}
IMAGE_URL=${BPB_VM_IMAGE:-https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2}
# The guest reaches the host proxy through QEMU's gateway address.
VM_PROXY=${BPB_VM_PROXY:-http://10.0.2.2:10808}
RPM=${1:-}
[[ -n "$RPM" && -f "$RPM" ]] || { echo "usage: $0 <bpb-*.rpm>" >&2; exit 2; }
RPM=$(cd "$(dirname "$RPM")" && pwd)/$(basename "$RPM")

ssh_vm() { ssh -i "$VM/vmkey" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "test@127.0.0.1" "$@"; }

mkdir -p "$VM"
cd "$VM"
[[ -f vmkey ]] || ssh-keygen -t ed25519 -N '' -f vmkey -C bpb-vm >/dev/null
[[ -f base.qcow2 ]] || curl -sSL -o base.qcow2 "$IMAGE_URL"
[[ -f seed.iso ]] || {
  mkdir -p seed
  cat > seed/user-data <<EOF
#cloud-config
users:
  - name: test
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat vmkey.pub)
ssh_pwauth: false
disable_root: false
EOF
  cat > seed/meta-data <<'EOF'
instance-id: bpb-live-1
local-hostname: bpb
EOF
  mkisofs -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data
}

shutdown() {
  ssh_vm 'sudo poweroff' >/dev/null 2>&1 || true
  [[ -f qemu.pid ]] && kill "$(cat qemu.pid)" 2>/dev/null || true
  rm -f qemu.pid
}
# BPB_VM_KEEP=1 leaves the guest running for debugging.
if [[ "${BPB_VM_KEEP:-0}" == "1" ]]; then
  trap 'echo "guest kept, port '"$PORT"'"' EXIT
else
  trap shutdown EXIT
fi

qemu-img create -q -f qcow2 -b base.qcow2 -F qcow2 disk.qcow2 20G
rm -f console.log
qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 \
  -drive file=disk.qcow2,if=virtio,cache=unsafe \
  -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=n0 \
  -display none -serial file:console.log -daemonize -pidfile qemu.pid

echo "waiting for the guest"
for _ in $(seq 1 60); do
  ssh_vm true >/dev/null 2>&1 && break
  sleep 2
done
ssh_vm true >/dev/null

echo "installing the package"
scp -q -i vmkey -P "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$RPM" test@127.0.0.1:/tmp/bpb.rpm
ssh_vm "sudo dnf -y --setopt=proxy='$VM_PROXY' --disablerepo='*openh264*' install /tmp/bpb.rpm" >/dev/null

echo "copying the live check"
for f in live_vpn.py http_vpn.py vm_live.sh; do
  scp -q -i vmkey -P "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "$HERE/$f" "test@127.0.0.1:/home/test/$f"
done
ssh_vm 'mkdir -p /home/test/.bpb-run && chmod 700 /home/test/.bpb-run; chmod +x /home/test/vm_live.sh; sudo systemctl reset-failed httpvpn 2>/dev/null || true'
ssh_vm 'sudo systemd-run --unit=httpvpn --collect /usr/bin/python3 /home/test/http_vpn.py >/dev/null'

# The tunnel captures this session's own traffic, so the check runs detached and
# the SSH channel is expected to drop. Pull the result afterwards.
ssh_vm 'sudo systemctl reset-failed bpblive 2>/dev/null || true; sudo systemd-run --unit=bpblive --collect /bin/bash /home/test/vm_live.sh >/dev/null'
echo "running the tunnel check"
sleep 60
for _ in $(seq 1 30); do
  ssh_vm 'sudo grep -q "^finished" /tmp/live_result.txt' 2>/dev/null && break
  sleep 5
done

result=$(ssh_vm 'sudo cat /tmp/live_result.txt' 2>/dev/null || true)
printf '%s\n' "$result"
printf '%s\n' "$result" | grep -q '^FAILURES: none$' && ! printf '%s\n' "$result" | grep -q '^FAIL ' && {
  echo "LIVE_VM_PASS"
  exit 0
}
echo "LIVE_VM_FAIL"
echo "--- unit state:"
ssh_vm 'sudo systemctl status bpblive --no-pager -l 2>&1 | tail -12; echo "--- result file:"; sudo ls -l /tmp/live_result.txt 2>&1; sudo cat /tmp/live_result.txt 2>&1 | tail -20; echo "--- helper log:"; sudo tail -5 /tmp/helper.log 2>&1' 2>&1 | tail -40
exit 1
