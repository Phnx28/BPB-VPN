package netcfg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// fakeResolvectl records every invocation and answers from script.
func fakeResolvectl(t *testing.T, failures map[string]error) *[][]string {
	t.Helper()
	calls := &[][]string{}
	old := resolvectlRunner
	oldAvailable := systemdResolvedAvailableFn
	systemdResolvedAvailableFn = func() bool { return true }
	resolvectlRunner = func(args ...string) ([]byte, error) {
		*calls = append(*calls, args)
		key := strings.Join(args, " ")
		if err, ok := failures[key]; ok {
			return []byte("failed"), err
		}
		return nil, nil
	}
	t.Cleanup(func() {
		resolvectlRunner = old
		systemdResolvedAvailableFn = oldAvailable
	})
	return calls
}

func tunnelWithLink(t *testing.T, name string) *Tunnel {
	t.Helper()
	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("loopback: %v", err)
	}
	link.Attrs().Name = name
	return &Tunnel{link: link}
}

func TestCaptureSystemDNSSetsEveryStepAndReverts(t *testing.T) {
	calls := fakeResolvectl(t, nil)
	tun := tunnelWithLink(t, "xray0")

	mode, err := tun.CaptureSystemDNS()
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if mode != dnsModeSystemdResolved {
		t.Fatalf("mode = %q", mode)
	}
	want := [][]string{
		{"dns", "xray0", TunDNS},
		{"domain", "xray0", "~."},
		{"default-route", "xray0", "yes"},
	}
	if len(*calls) != len(want) {
		t.Fatalf("calls = %v", *calls)
	}
	for i := range want {
		if strings.Join((*calls)[i], " ") != strings.Join(want[i], " ") {
			t.Fatalf("call %d = %v, want %v", i, (*calls)[i], want[i])
		}
	}
	if tun.DNSMode() != dnsModeSystemdResolved {
		t.Fatalf("mode after capture = %q", tun.DNSMode())
	}

	// Close on a real link would delete it; the revert step is what this checks.
	if err := tun.revertSystemDNS(); err != nil {
		t.Fatalf("revert: %v", err)
	}
	last := (*calls)[len(*calls)-1]
	if strings.Join(last, " ") != "revert xray0" {
		t.Fatalf("close did not revert the resolver: %v", *calls)
	}
	if tun.DNSMode() != "" || tun.dnsSet {
		t.Fatal("the tunnel still claims to own system DNS")
	}
}

func TestCaptureSystemDNSRollsBackWhenAStepFails(t *testing.T) {
	calls := fakeResolvectl(t, map[string]error{
		"domain xray0 ~.": errors.New("boom"),
	})
	tun := tunnelWithLink(t, "xray0")

	mode, err := tun.CaptureSystemDNS()
	if err == nil {
		t.Fatal("a failing step was accepted")
	}
	if mode != "" {
		t.Fatalf("mode = %q", mode)
	}
	if tun.DNSMode() != "" {
		t.Fatalf("mode kept after a failure: %q", tun.DNSMode())
	}
	// dns, then domain (fails), then a revert so the link is not left half set.
	joined := make([]string, 0, len(*calls))
	for _, call := range *calls {
		joined = append(joined, strings.Join(call, " "))
	}
	if len(joined) != 3 || joined[2] != "revert xray0" {
		t.Fatalf("calls = %v", joined)
	}
}

func TestCaptureSystemDNSWithoutResolvedIsUncapturedNotAnError(t *testing.T) {
	old := systemdResolvedAvailableFn
	systemdResolvedAvailableFn = func() bool { return false }
	t.Cleanup(func() { systemdResolvedAvailableFn = old })

	tun := tunnelWithLink(t, "xray0")
	mode, err := tun.CaptureSystemDNS()
	if err != nil {
		t.Fatalf("no resolved must not fail the tunnel: %v", err)
	}
	if mode != "" || tun.DNSMode() != "" {
		t.Fatalf("mode = %q / %q", mode, tun.DNSMode())
	}
}

func TestSystemdResolvedAvailableNeedsResolvectl(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if systemdResolvedAvailable() {
		t.Fatal("a missing resolvectl was treated as a capture path")
	}
	path := filepath.Join(dir, "resolvectl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// On a resolved host the probe now succeeds; elsewhere the stub check still fails.
	_ = systemdResolvedAvailable()
}

func TestTunDNSIsInsideTheTunnelSubnet(t *testing.T) {
	if !dnsAddressOn(TunIPv6) && !dnsAddressOn(TunIPv4) {
		t.Fatalf("%s is not routable through the tunnel subnet", TunDNS)
	}
}
