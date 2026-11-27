#!/usr/bin/env bash
# Installs the real DEB in a disposable Ubuntu 24.04 cloud VM and starts the
# installed GUI. It never installs anything on the host and does not disable TLS
# verification.
#
#   integration/linux/vm/run-vm-ubuntu.sh dist/bpb-<version>-linux-amd64.deb
#
# Requirements: qemu-system-x86_64 with KVM, curl, ssh, scp, mkisofs, and a
# proxy if the host needs one (BPB_VM_PROXY, default http://10.0.2.2:10808).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
VM=${BPB_VM_UBUNTU_DIR:-$HOME/.cache/bpb-vm-ubuntu}
PORT=${BPB_VM_UBUNTU_PORT:-2223}
IMAGE_URL=${BPB_VM_UBUNTU_IMAGE:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}
VM_PROXY=${BPB_VM_PROXY:-http://10.0.2.2:10808}
DEB=${1:-}
[[ -n "$DEB" && -f "$DEB" ]] || { echo "usage: $0 <bpb-*.deb>" >&2; exit 2; }
DEB=$(cd "$(dirname "$DEB")" && pwd)/$(basename "$DEB")

ssh_vm() {
  ssh -i "$VM/vmkey" -p "$PORT" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "test@127.0.0.1" "$@"
}

mkdir -p "$VM"
cd "$VM"
[[ -f vmkey ]] || ssh-keygen -t ed25519 -N '' -f vmkey -C bpb-vm-ubuntu >/dev/null
[[ -f base.img ]] || curl -fL --retry 5 --retry-all-errors -C - -o base.img "$IMAGE_URL"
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
instance-id: bpb-ubuntu-1
local-hostname: bpb-ubuntu
EOF
  mkisofs -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data
}

shutdown() {
  ssh_vm 'sudo poweroff' >/dev/null 2>&1 || true
  [[ -f qemu.pid ]] && kill "$(cat qemu.pid)" 2>/dev/null || true
  rm -f qemu.pid
}
trap shutdown EXIT

qemu-img create -q -f qcow2 -b base.img -F qcow2 disk.qcow2 20G
rm -f console.log
qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 \
  -drive file=disk.qcow2,if=virtio,cache=unsafe \
  -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=n0 \
  -display none -serial file:console.log -daemonize -pidfile qemu.pid

echo "waiting for the guest"
for _ in $(seq 1 90); do
  ssh_vm true >/dev/null 2>&1 && break
  sleep 2
done
ssh_vm true >/dev/null

echo "installing the package"
scp -q -i vmkey -P "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  "$DEB" test@127.0.0.1:/tmp/bpb.deb
APT="sudo apt-get -o Acquire::http::Proxy=$VM_PROXY -o Acquire::https::Proxy=$VM_PROXY -o Acquire::Retries=10 -o Acquire::http::Pipeline-Depth=0"
ssh_vm "$APT update"
for attempt in 1 2 3 4 5; do
  if ssh_vm "sudo DEBIAN_FRONTEND=noninteractive $APT install -y --no-install-recommends /tmp/bpb.deb"; then
    break
  fi
  echo "package install attempt $attempt failed; retrying"
  ssh_vm "sudo dpkg --configure -a || true"
  sleep 5
done
ssh_vm "sudo dpkg --configure -a"
ssh_vm "sudo DEBIAN_FRONTEND=noninteractive $APT install -y --no-install-recommends xvfb xauth libgl1-mesa-dri dbus dbus-x11 procps"

ssh_vm 'set -eux
dpkg -s bpb >/dev/null
test -x /usr/lib/bpb/bpb
test -x /usr/lib/bpb/bpb-session
test -x /usr/libexec/bpb-net
test -s /usr/lib/bpb/data/bpb/geoip.dat
test -s /usr/lib/bpb/data/bpb/tor
test -L /usr/bin/bpb
test "$(readlink /usr/bin/bpb)" = "../lib/bpb/bpb"
grep -q "id=\"org.bpb.net.session\"" /usr/share/polkit-1/actions/org.bpb.net.policy
grep -q "^Exec=bpb$" /usr/share/applications/com.bpb.bpb.desktop
grep -q "u bpb-session" /usr/lib/sysusers.d/bpb-session.conf
test "$(id -u bpb-session)" -gt 0
test "$(getent passwd bpb-session | cut -d: -f6)" = "/var/lib/bpb"
test "$(getent passwd bpb-session | cut -d: -f7)" = "/usr/sbin/nologin"
test ! -e /usr/lib/bpb/lib/libdartjni.so
test -z "$(find /usr/lib/bpb -type f -perm /022 -print -quit)"
timeout 10s /usr/lib/bpb/data/bpb/tor --version | head -1
sudo -u test mkdir -p /home/test/bpb-run /home/test/bpb-config /home/test/bpb-data
sudo -u test chmod 700 /home/test/bpb-run
set +e
sudo -u test env HOME=/home/test XDG_RUNTIME_DIR=/home/test/bpb-run \
  XDG_CONFIG_HOME=/home/test/bpb-config XDG_DATA_HOME=/home/test/bpb-data \
  GSETTINGS_BACKEND=memory LIBGL_ALWAYS_SOFTWARE=1 \
  xvfb-run -a timeout 25s /usr/lib/bpb/bpb >/tmp/gui.log 2>&1
code=$?
set -e
cat /tmp/gui.log
echo "GUI_EXIT=$code"
test "$code" -eq 124
echo UBUNTU_VM_SMOKE_PASS'
