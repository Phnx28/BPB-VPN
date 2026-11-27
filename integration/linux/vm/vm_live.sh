#!/bin/bash
# Runs inside the guest as root. It starts the real helper, then the live check
# as the unprivileged user, and writes everything to /tmp/live_result.txt.
# It is detached from SSH because the tunnel captures this session's traffic.
set -u
exec >/tmp/live_result.txt 2>&1
echo "started $(date -Is) uid=$(id -u)"
rm -f /tmp/helper.log /home/test/.bpb-run/session.sock
PKEXEC_UID=1000 /usr/libexec/bpb-net \
  --socket /home/test/.bpb-run/session.sock \
  --assets /usr/lib/bpb/data/bpb >/tmp/helper.log 2>&1 &
helper=$!
sleep 3
echo "helper alive: $(kill -0 $helper 2>/dev/null && echo yes || echo no)"
timeout 180 runuser -u test -- python3 -u /home/test/live_vpn.py
echo "client rc=$?"
kill $helper 2>/dev/null
echo "finished $(date -Is)"
