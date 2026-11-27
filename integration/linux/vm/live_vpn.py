#!/usr/bin/env python3
"""Live VPN check inside a disposable Fedora VM.

Run as the desktop test user. It connects to a bpb-session that bpb-net started
as root, turns on full-device mode with a real TUN, and then checks, from the
same unprivileged user:

  * the tunnel interface exists,
  * systemd-resolved was pointed at the tunnel and answers through it,
  * HTTP to a local server reached through the tunnel,
  * stopping restores DNS, routes, nftables and the interface.

Exit code 0 means every check passed. It prints one line per check.
"""

import json
import os
import select
import socket
import subprocess
import sys
import time

SOCKET = os.environ.get("BPB_SOCKET", "/home/test/.bpb-run/session.sock")
IFACE = os.environ.get("BPB_IFACE", "xray0")
HTTP = os.environ.get("BPB_HTTP", "http://10.0.2.15:8081/")
DNS_NAME = os.environ.get("BPB_DNS_NAME", "example.com")

config = json.dumps(
    {
        "log": {"loglevel": "warning"},
        "dns": {"servers": [{"address": "10.0.2.3", "port": 53}]},
        "inbounds": [
            {
                "tag": "tun",
                "protocol": "tun",
                "settings": {"name": IFACE, "MTU": 1400},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            }
        ],
        "outbounds": [
            {"tag": "dns-out", "protocol": "dns", "settings": {"rules": [{"action": "hijack"}]}},
            {"tag": "direct", "protocol": "freedom"},
        ],
        "routing": {
            "rules": [
                {"inboundTag": ["tun"], "port": 53, "outboundTag": "dns-out"},
                {"inboundTag": ["tun"], "network": "tcp", "outboundTag": "direct"},
            ]
        },
    }
)

failures = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ((" " + detail) if detail else ""), flush=True)
    if not ok:
        failures.append(name)


class Session:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        deadline = time.time() + 20
        while True:
            try:
                self.sock.connect(path)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.1)
        self.buffer = b""
        self.pending_events = []
        self.next_id = 0

    def _read_line(self, timeout):
        """One NDJSON line, or None on timeout. select+recv, because a buffered
        reader cannot be reused after a timeout."""
        deadline = time.time() + timeout
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                line, self.buffer = self.buffer[:newline], self.buffer[newline + 1:]
                return line
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            ready, _, _ = select.select([self.sock], [], [], remaining)
            if not ready:
                return None
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("session closed")
            self.buffer += chunk

    def call(self, method, args=None, timeout=60):
        self.next_id += 1
        request = {"id": self.next_id, "method": method}
        if args is not None:
            request["args"] = args
        self.sock.sendall((json.dumps(request) + "\n").encode())
        while True:
            line = self._read_line(timeout)
            if line is None:
                raise RuntimeError("no answer to " + method)
            message = json.loads(line)
            if message.get("event"):
                # Keep every event: stop can report "disconnected" before its
                # own reply arrives, and the waiter must still see it.
                self.pending_events.append(message)
                continue
            if message.get("id") == self.next_id:
                if message.get("error"):
                    raise RuntimeError(message["error"])
                return message.get("result")

    def wait_state(self, want, timeout=90):
        deadline = time.time() + timeout
        for message in list(self.pending_events):
            if message.get("event") != "state":
                continue
            payload = message.get("data") or {}
            if payload.get("state") == want:
                self.pending_events.remove(message)
                return payload
        while time.time() < deadline:
            line = self._read_line(min(5, max(0.5, deadline - time.time())))
            if line is None:
                continue
            message = json.loads(line)
            if message.get("event") != "state":
                continue
            payload = message.get("data") or {}
            if payload.get("state") == want:
                return payload
        raise RuntimeError("state " + want + " did not arrive")

    def close(self):
        self.sock.close()


def sh(*argv):
    return subprocess.run(argv, capture_output=True, text=True)


def main():
    session = Session(SOCKET)
    initial = session.call("state")
    check("initial state is disconnected", (initial or {}).get("state") == "disconnected", str(initial))

    session.call(
        "start",
        {"config": config, "remark": "live-vm", "proxyOnly": False, "mtu": 1400},
    )
    session.wait_state("connected")
    check("session reports connected", True)

    link = sh("ip", "-o", "link", "show", IFACE)
    check("tunnel interface exists", link.returncode == 0 and IFACE in link.stdout)

    rules = sh("ip", "rule", "show")
    check("policy rules installed", rules.returncode == 0 and "12002" in rules.stdout)

    route = sh("ip", "route", "show", "table", "51900")
    check("tunnel table has a default route", route.returncode == 0 and "default" in route.stdout)

    dns = sh("resolvectl", "dns", IFACE)
    check("resolved was pointed at the tunnel", "10.10.14.2" in dns.stdout, dns.stdout.strip())

    default_route = sh("resolvectl", "default-route", IFACE)
    check("resolved uses the tunnel for every domain", "yes" in default_route.stdout, default_route.stdout.strip())

    # A real lookup: resolved sends the query to 10.10.14.2, the packet enters
    # the TUN, and Xray answers it through its dns outbound.
    lookup = sh("resolvectl", "query", DNS_NAME)
    check("DNS resolves through the tunnel", lookup.returncode == 0 and "10.0.2.3" not in lookup.stdout and ":" in lookup.stdout, lookup.stdout.strip().splitlines()[0] if lookup.stdout else lookup.stderr.strip()[:80])

    http = sh("curl", "--silent", "--show-error", "--max-time", "15", HTTP)
    check("HTTP through the tunnel", http.returncode == 0 and "vpn-ok" in http.stdout, http.stdout.strip()[:80] or http.stderr.strip()[:80])

    iface_traffic = sh("sudo", "nft", "list", "table", "inet", "bpb_net")
    check("session scope is marked in nftables", iface_traffic.returncode == 0 and "bpb-net" in iface_traffic.stdout)

    session.call("stop")
    session.wait_state("disconnected")
    session.close()

    time.sleep(1)
    link_after = sh("ip", "-o", "link", "show", IFACE)
    check("tunnel interface removed", link_after.returncode != 0)

    dns_after = sh("resolvectl", "dns", IFACE)
    check("resolved no longer names the tunnel", "10.10.14.2" not in dns_after.stdout, dns_after.stderr.strip()[:80])

    rules_after = sh("ip", "rule", "show")
    check("policy rules removed", "12002" not in rules_after.stdout)

    nft_after = sh("sudo", "nft", "list", "table", "inet", "bpb_net")
    check("nftables table removed", nft_after.returncode != 0)

    resolv = open("/etc/resolv.conf").read()
    check("resolv.conf back on the resolved stub", "127.0.0.53" in resolv)

    print("FAILURES: " + (", ".join(failures) if failures else "none"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
