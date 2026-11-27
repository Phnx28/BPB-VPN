package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// TunDNS is the address the system resolver is pointed at in VPN mode. It is
// not assigned to the tunnel: a query to it is routed into the TUN, read by
// Xray and answered by its DNS module, the same way Android's VpnService DNS
// server works.
const TunDNS = "10.10.14.2"

// dnsModeSystemdResolved is the only captured mode. Other resolver setups are
// reported as uncaptured instead of being guessed at.
const dnsModeSystemdResolved = "systemd-resolved"

// resolvectlTimeout bounds each resolvectl call. resolved can be reachable but
// unresponsive (a namespace, a hung daemon); the tunnel must not wait on it.
const resolvectlTimeout = 3 * time.Second

// resolvectlRunner runs resolvectl. Tests replace it.
var resolvectlRunner = func(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), resolvectlTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
}

// CaptureSystemDNS points systemd-resolved at the tunnel and routes every
// domain through it, so name lookups cannot use the physical link's resolver.
//
// It returns "" and no error when this system has no systemd-resolved: VPN
// mode still works, but DNS is not captured and the caller must say so.
func (t *Tunnel) CaptureSystemDNS() (string, error) {
	if t.link == nil {
		return "", errors.New("no interface to capture DNS on")
	}
	if !systemdResolvedAvailableFn() {
		return "", nil
	}
	iface := t.link.Attrs().Name
	steps := [][]string{
		{"dns", iface, TunDNS},
		{"domain", iface, "~."},
		{"default-route", iface, "yes"},
	}
	for _, args := range steps {
		if err := runResolvectl(args...); err != nil {
			// A half-applied takeover is worse than none: put the link back.
			_ = runResolvectl("revert", iface)
			return "", err
		}
	}
	t.dnsIface = iface
	t.dnsSet = true
	t.dnsMode = dnsModeSystemdResolved
	return dnsModeSystemdResolved, nil
}

// DNSWarning is the reason the resolver was not captured, or "".
func (t *Tunnel) DNSWarning() string {
	if t.dnsErr == nil {
		return ""
	}
	return t.dnsErr.Error()
}

// DNSMode is "systemd-resolved" when the system resolver was pointed at the
// tunnel, and "" when name resolution stays on the physical link.
func (t *Tunnel) DNSMode() string { return t.dnsMode }

// revertSystemDNS drops the tunnel's DNS configuration. Other links are not
// touched: revert acts on this interface only.
func (t *Tunnel) revertSystemDNS() error {
	if !t.dnsSet {
		return nil
	}
	t.dnsSet = false
	t.dnsMode = ""
	if err := runResolvectl("revert", t.dnsIface); err != nil {
		return fmt.Errorf("revert system DNS on %s: %w", t.dnsIface, err)
	}
	return nil
}

func runResolvectl(args ...string) error {
	out, err := resolvectlRunner(args...)
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("resolvectl %s: %s", strings.Join(args, " "), message)
	}
	return nil
}

// systemdResolvedAvailableFn is the availability probe. Tests replace it.
var systemdResolvedAvailableFn = systemdResolvedAvailable

// systemdResolvedAvailable reports whether resolved is running. resolvectl can
// be installed while resolved is not, and then the calls fail; checking both
// keeps the failure out of the tunnel setup path.
func systemdResolvedAvailable() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	if _, err := os.Stat("/run/systemd/resolve"); err != nil {
		return false
	}
	// A resolv.conf that is not the resolved stub means something else owns
	// name resolution; pointing resolved at the tunnel would not take effect.
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "127.0.0.53") || strings.Contains(string(data), "systemd-resolved")
}

// dnsAddressOn reports whether addr is the tunnel's DNS address, used by the
// safety checks in tests.
func dnsAddressOn(address string) bool {
	_, network, err := net.ParseCIDR(address)
	if err != nil {
		return false
	}
	return network.Contains(net.ParseIP(TunDNS))
}
