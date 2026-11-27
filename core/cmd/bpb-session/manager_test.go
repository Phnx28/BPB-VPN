package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTrafficMeter(t *testing.T) {
	var m trafficMeter
	m.sample("proxy,uplink,100;proxy,downlink,200;direct,uplink,7;direct,downlink,9;" +
		"block,uplink,50;dns-out,downlink,60;exit,uplink,70;chain-1,uplink,80;" +
		"redirect-out-1,uplink,90;proxy,bogus,10;direct,uplink,nope")
	got := m.rate
	if got.proxyUp != 100 || got.proxyDown != 200 || got.directUp != 7 || got.directDown != 9 {
		t.Fatalf("rate = %+v", got)
	}
	m.sample("proxy,uplink,5")
	if m.total.proxyUp != 105 || m.total.proxyDown != 200 || m.total.directUp != 7 {
		t.Fatalf("total = %+v", m.total)
	}
	if m.rate.proxyUp != 5 || m.rate.proxyDown != 0 {
		t.Fatalf("second rate = %+v", m.rate)
	}
}

func TestAttachLogsPreservesOtherFields(t *testing.T) {
	config := `{"log":{"loglevel":"warning"},"inbounds":[]}`
	got, err := attachLogs(config, "/tmp/xray.log")
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal([]byte(got), &c); err != nil {
		t.Fatal(err)
	}
	log := c["log"].(map[string]any)
	if log["error"] != "/tmp/xray.log" || log["access"] != "/tmp/xray.log" || log["loglevel"] != "warning" {
		t.Fatalf("log = %v", log)
	}
}

func TestAttachLogsLeavesBrokenJSONAlone(t *testing.T) {
	got, err := attachLogs("not json", "/tmp/x.log")
	if err != nil || got != "not json" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestTunName(t *testing.T) {
	got, err := tunName(`{"inbounds":[{"protocol":"mixed","settings":{}},{"protocol":"tun","settings":{"name":"xray9"}}]}`)
	if err != nil || got != "xray9" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := tunName(`{"inbounds":[{"protocol":"tun","settings":{}}]}`); err != nil || got != "xray0" {
		t.Fatalf("default = %q, %v", got, err)
	}
	if _, err := tunName(`{"inbounds":[]}`); err == nil {
		t.Fatal("a config without a tun inbound was accepted")
	}
}

func TestRetryDelay(t *testing.T) {
	want := []time.Duration{2, 4, 8, 16, 30, 30, 30}
	for i, d := range want {
		if got := retryDelay(i); got != d*time.Second {
			t.Fatalf("retryDelay(%d) = %v, want %v", i, got, d*time.Second)
		}
	}
}

func TestValidateVPNSafety(t *testing.T) {
	base := `{
		"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0"}}],
		"outbounds":[{"tag":"dns-out","protocol":"dns"},{"tag":"direct","protocol":"freedom"}],
		"dns":{"servers":[{"address":"1.1.1.1"}]},
		"routing":{"rules":[{"inboundTag":["tun","mixed-in"],"port":53,"outboundTag":"dns-out"}]}
	}`
	if err := validateVPNSafety(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []struct {
		name string
		cfg  string
	}{
		{"no dns module", `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`},
		{"no dns outbound", `{"inbounds":[{"tag":"tun","protocol":"tun"}],"dns":{},"outbounds":[],"routing":{"rules":[{"port":53,"outboundTag":"direct"}]}}`},
		{"no capture rule", `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{},"routing":{"rules":[]}}`},
		{"capture for another inbound", `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{},"routing":{"rules":[{"inboundTag":["mixed-in"],"port":53,"outboundTag":"dns-out"}]}}`},
		{"no tun", `{"inbounds":[{"tag":"mixed-in","protocol":"mixed"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`},
	}
	for _, c := range cases {
		if err := validateVPNSafety(c.cfg); err == nil {
			t.Fatalf("%s was accepted", c.name)
		}
	}
	universal := `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`
	if err := validateVPNSafety(universal); err != nil {
		t.Fatalf("a universal capture rule was rejected: %v", err)
	}
	stringPort := `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{},"routing":{"rules":[{"port":"53","outboundTag":"dns-out"}]}}`
	if err := validateVPNSafety(stringPort); err != nil {
		t.Fatalf("a string port was rejected: %v", err)
	}

	unsafe := []struct {
		name string
		cfg  string
		want string
	}{
		{
			"string localhost",
			`{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":["localhost"]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`,
			"localhost DNS",
		},
		{
			"object tcp localhost",
			`{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":[{"address":"tcp://localhost:53"}]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`,
			"localhost DNS",
		},
		{
			"systemd-resolved stub",
			`{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":["127.0.0.53"]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`,
			"localhost DNS",
		},
		{
			"loopback port 53",
			`{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":["127.0.0.1"]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`,
			"localhost DNS",
		},
		{
			"domain fronting local-dns",
			`{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":[{"tag":"local-dns","address":"localhost"}]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`,
			"Domain Fronting",
		},
	}
	for _, c := range unsafe {
		err := validateVPNSafety(c.cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: got %v, want substring %q", c.name, err, c.want)
		}
	}

	exitDNS := `{"inbounds":[{"tag":"tun","protocol":"tun"}],"outbounds":[{"tag":"dns-out","protocol":"dns"}],"dns":{"servers":["1.1.1.1",{"tag":"exit-dns","address":"127.0.0.1","port":10830}]},"routing":{"rules":[{"port":53,"outboundTag":"dns-out"}]}}`
	if err := validateVPNSafety(exitDNS); err != nil {
		t.Fatalf("exit-dns on 127.0.0.1:10830 was rejected: %v", err)
	}
}

func TestPerAppStartValidation(t *testing.T) {
	m := newManager(t.TempDir(), t.TempDir(), nil, func(string, any) {})
	config := `{"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0"}}]}`
	cases := []struct {
		name string
		o    startOptions
		want string
	}{
		{"include", startOptions{Config: config, PerAppMode: "include"}, "not supported"},
		{"exclude", startOptions{Config: config, PerAppMode: "exclude"}, "not supported"},
		{"proxy-only include", startOptions{Config: config, ProxyOnly: true, PerAppMode: "include", Apps: []string{"a"}}, "not supported"},
		{"unknown mode", startOptions{Config: config, PerAppMode: "sometimes"}, "unknown per-app mode"},
	}
	for _, c := range cases {
		err := m.Start(c.o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func makeTestAssetsDir(t *testing.T) string {
	t.Helper()
	assets := t.TempDir()
	for _, name := range geoFiles {
		if err := os.WriteFile(filepath.Join(assets, name), []byte("test "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return assets
}

type fakeHelper struct {
	mu      sync.Mutex
	methods []string
	onTun   func(id int, req tunRequest, peer *net.UnixConn)
}

func startFakeHelper(t *testing.T, onTun func(id int, req tunRequest, peer *net.UnixConn)) (*helperClient, *fakeHelper) {
	t.Helper()
	clientConn, peerConn := testSocketPair(t)
	fh := &fakeHelper{onTun: onTun}
	go func() {
		buf := make([]byte, 4096)
		var pending []byte
		for {
			for {
				idx := -1
				for i, b := range pending {
					if b == '\n' {
						idx = i
						break
					}
				}
				if idx < 0 {
					break
				}
				line := pending[:idx]
				pending = pending[idx+1:]
				var f helperFrame
				if err := json.Unmarshal(line, &f); err != nil {
					return
				}
				fh.mu.Lock()
				fh.methods = append(fh.methods, f.Method)
				fh.mu.Unlock()
				switch f.Method {
				case "tun":
					var req tunRequest
					raw, _ := json.Marshal(f.Args)
					_ = json.Unmarshal(raw, &req)
					if fh.onTun != nil {
						fh.onTun(f.ID, req, peerConn)
					} else {
						rep := fmt.Sprintf(`{"id":%d,"error":"tun rejected"}`+"\n", f.ID)
						_, _ = peerConn.Write([]byte(rep))
					}
				case "down":
					rep := fmt.Sprintf(`{"id":%d,"result":{"ok":true}}`+"\n", f.ID)
					_, _ = peerConn.Write([]byte(rep))
				}
			}
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			pending = append(pending, buf[:n]...)
		}
	}()
	hc := newHelperClient(clientConn)
	t.Cleanup(hc.Close)
	return hc, fh
}

func (f *fakeHelper) history() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.methods)
}

func TestStaleConnectDoesNotSendDownOrLeakFD(t *testing.T) {
	vpnCfg := `{
		"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0"}}],
		"outbounds":[{"tag":"dns-out","protocol":"dns"},{"tag":"direct","protocol":"freedom"}],
		"dns":{"servers":["1.1.1.1"]},
		"routing":{"rules":[{"inboundTag":["tun"],"port":53,"outboundTag":"dns-out"}]}
	}`
	proxyCfg := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed","settings":{"auth":"noauth"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]
	}`, freePort(t))

	firstTunSeen := make(chan struct{})
	releaseFirstTun := make(chan struct{})
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	hc, fh := startFakeHelper(t, func(id int, _ tunRequest, peer *net.UnixConn) {
		close(firstTunSeen)
		<-releaseFirstTun
		// Return a real FD to verify the superseded connect closes it without calling down.
		msg := fmt.Sprintf(`{"id":%d,"result":{"ok":true,"dnsCapture":"systemd-resolved"}}`+"\n", id)
		_, _, _ = peer.WriteMsgUnix([]byte(msg), unix.UnixRights(int(pw.Fd())), nil)
		_ = pw.Close()
	})

	var mu sync.Mutex
	var states []string
	m := newManager(makeTestAssetsDir(t), t.TempDir(), hc, func(event string, data any) {
		if event != "state" {
			return
		}
		mu.Lock()
		states = append(states, data.(map[string]any)["state"].(string))
		mu.Unlock()
	})
	defer m.Stop()

	if err := m.Start(startOptions{Config: vpnCfg, MTU: 1500}); err != nil {
		t.Fatal(err)
	}
	<-firstTunSeen

	// Start a second (proxy) session while attempt 1 is blocked in requestTun,
	// then let the fake helper finish attempt 1's tun reply and process down.
	start2Err := make(chan error, 1)
	go func() {
		start2Err <- m.Start(startOptions{Config: proxyCfg, ProxyOnly: true, MTU: 1500})
	}()
	time.Sleep(30 * time.Millisecond)
	close(releaseFirstTun)
	if err := <-start2Err; err != nil {
		t.Fatal(err)
	}

	// Wait for attempt 2 to connect.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.stateName() == stateConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if m.stateName() != stateConnected {
		t.Fatalf("state = %s, want connected", m.stateName())
	}

	// Late FD passed to attempt 1 must have been closed (pipe hits EOF).
	buf := make([]byte, 1)
	eofDone := make(chan error, 1)
	go func() {
		_, rerr := pr.Read(buf)
		eofDone <- rerr
	}()
	select {
	case <-eofDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stale connect leaked its passed FD")
	}

	// Only one down (from Start #2's stopLocked), never a trailing stale down from attempt 1.
	time.Sleep(50 * time.Millisecond)
	if got := fh.history(); !slices.Equal(got, []string{"tun", "down"}) {
		t.Fatalf("helper calls = %v, want [tun down]", got)
	}
}

func TestFailureInvalidatesAttemptAndStopsVerifyRetry(t *testing.T) {
	proxyCfg := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed","settings":{"auth":"noauth"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]
	}`, freePort(t))

	var mu sync.Mutex
	var states []map[string]any
	m := newManager(makeTestAssetsDir(t), t.TempDir(), nil, func(event string, data any) {
		if event != "state" {
			return
		}
		mu.Lock()
		states = append(states, data.(map[string]any))
		mu.Unlock()
	})
	defer m.Stop()

	if err := m.Start(startOptions{Config: proxyCfg, ProxyOnly: true, Verify: true}); err != nil {
		t.Fatal(err)
	}
	// Let connect start and enter verifyLoop.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.controller.IsRunning() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	m.opMu.Lock()
	a := m.active
	m.opMu.Unlock()
	if a == nil {
		t.Fatal("expected active attempt")
	}

	m.fail(a, errors.New("exit died"))
	// Second fail call must be ignored.
	m.fail(a, errors.New("duplicate fail"))

	if st := m.currentState(); st["state"] != string(stateDisconnected) || st["error"] != "exit died" {
		t.Fatalf("state after fail = %v", st)
	}
	// Ensure verifyLoop does not resurrect stateConnecting after fail.
	time.Sleep(100 * time.Millisecond)
	if st := m.currentState(); st["state"] != string(stateDisconnected) || st["error"] != "exit died" {
		t.Fatalf("state mutated after fail = %v", st)
	}
}

func TestDNSWarningPersistedAndCleared(t *testing.T) {
	vpnCfg := `{
		"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0"}}],
		"outbounds":[{"tag":"dns-out","protocol":"dns"},{"tag":"direct","protocol":"freedom"}],
		"dns":{"servers":["1.1.1.1"]},
		"routing":{"rules":[{"inboundTag":["tun"],"port":53,"outboundTag":"dns-out"}]}
	}`
	hc, _ := startFakeHelper(t, func(id int, _ tunRequest, peer *net.UnixConn) {
		// Return an unusable FD (<3 fails requestTun; use a pipe FD so requestTun succeeds,
		// and expect controller.Start to fail or succeed? Wait: Xray TUNGETIFF checks IFF_TUN,
		// so test the state transition directly via a fake tunResult or observe fail on controller).
		pr, pw, _ := os.Pipe()
		defer pr.Close()
		defer pw.Close()
		msg := fmt.Sprintf(`{"id":%d,"result":{"ok":true,"dnsCapture":"","dnsWarning":"resolved inactive"}}`+"\n", id)
		_, _, _ = peer.WriteMsgUnix([]byte(msg), unix.UnixRights(int(pw.Fd())), nil)
	})

	var mu sync.Mutex
	var events []map[string]any
	m := newManager(makeTestAssetsDir(t), t.TempDir(), hc, func(event string, data any) {
		if event == "state" {
			mu.Lock()
			events = append(events, data.(map[string]any))
			mu.Unlock()
		}
	})
	defer m.Stop()

	if err := m.Start(startOptions{Config: vpnCfg, MTU: 1500}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.stateName() == stateDisconnected {
			mu.Lock()
			n := len(events)
			mu.Unlock()
			if n >= 2 {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	sawWarning := false
	for _, ev := range events {
		if w, ok := ev["dnsWarning"].(string); ok && strings.Contains(w, "resolved inactive") {
			sawWarning = true
		}
	}
	if !sawWarning {
		t.Fatalf("did not emit dnsWarning in state events: %v", events)
	}
	last := events[len(events)-1]
	if last["state"] != string(stateDisconnected) || last["dnsWarning"] != nil {
		t.Fatalf("final disconnected state did not clear dnsWarning: %v", last)
	}
}

func TestDNSWarningPersistedAcrossVerifyConnected(t *testing.T) {
	var mu sync.Mutex
	var events []map[string]any
	m := newManager(makeTestAssetsDir(t), t.TempDir(), nil, func(event string, data any) {
		if event == "state" {
			mu.Lock()
			events = append(events, data.(map[string]any))
			mu.Unlock()
		}
	})

	m.opMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	a := &attempt{gen: 1, ctx: ctx, cancel: cancel, dnsWarning: "systemd-resolved was not found"}
	m.active = a
	m.setStateLocked(stateConnecting, "", a.dnsWarning)
	m.opMu.Unlock()

	m.setDetail(a, "Checking connection…")
	m.setAttemptState(a, stateConnected, "")
	if got := m.currentState()["dnsWarning"]; got != "systemd-resolved was not found" {
		t.Fatalf("connected state lost dnsWarning: %v", got)
	}
	m.Stop()
	if got := m.currentState()["dnsWarning"]; got != nil {
		t.Fatalf("Stop did not clear dnsWarning: %v", got)
	}
}

func TestPrepareSSHDialHost(t *testing.T) {
	m := newManager(t.TempDir(), t.TempDir(), nil, func(string, any) {})
	m.resolveHost = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "bad.invalid" {
			return nil, errors.New("no such host")
		}
		return []net.IPAddr{
			{IP: net.ParseIP("2001:db8::1")},
			{IP: net.ParseIP("198.51.100.10")},
		}, nil
	}

	got, err := m.prepareSSHDialHost(context.Background(), `{"host":"ssh.example.com","port":22}`, true)
	if err != nil || got != "198.51.100.10" {
		t.Fatalf("prepareSSHDialHost(domain) = (%q, %v), want 198.51.100.10", got, err)
	}
	// IP literal needs no lookup.
	got, err = m.prepareSSHDialHost(context.Background(), `{"host":"203.0.113.5","port":22}`, true)
	if err != nil || got != "" {
		t.Fatalf("prepareSSHDialHost(ip) = (%q, %v)", got, err)
	}
	// ProxyOnly skips pre-resolution.
	got, err = m.prepareSSHDialHost(context.Background(), `{"host":"bad.invalid","port":22}`, false)
	if err != nil || got != "" {
		t.Fatalf("prepareSSHDialHost(proxyOnly) = (%q, %v)", got, err)
	}
	// Failed resolution in VPN mode fails fast.
	if _, err := m.prepareSSHDialHost(context.Background(), `{"host":"bad.invalid","port":22}`, true); err == nil {
		t.Fatal("failed SSH host resolution did not return an error")
	}
}

func TestExitDirectStartsBeforeRequestTun(t *testing.T) {
	assets := makeTestAssetsDir(t)
	psiphon := filepath.Join(assets, "bpb-psiphon")
	// Fake psiphon emits {"event":"ready"} and sleeps until stdin closes or SIGTERM.
	script := "#!/bin/sh\necho '{\"event\":\"ready\"}'\ncat >/dev/null\n"
	if err := os.WriteFile(psiphon, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "psiphon_config.json"), []byte(`{"NetworkID":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_PSIPHON", psiphon)

	vpnCfg := `{
		"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0"}}],
		"outbounds":[{"tag":"dns-out","protocol":"dns"},{"tag":"proxy","protocol":"socks","settings":{"address":"127.0.0.1","port":10829}}],
		"dns":{"servers":["1.1.1.1"]},
		"routing":{"rules":[{"inboundTag":["tun"],"port":53,"outboundTag":"dns-out"}]}
	}`

	var exitRunningAtTun bool
	tunCalled := make(chan struct{})
	var m *manager
	hc, _ := startFakeHelper(t, func(id int, _ tunRequest, peer *net.UnixConn) {
		m.opMu.Lock()
		exitRunningAtTun = m.active != nil && m.active.exit != nil
		m.opMu.Unlock()
		close(tunCalled)
		rep := fmt.Sprintf(`{"id":%d,"error":"stop after check"}`+"\n", id)
		_, _ = peer.Write([]byte(rep))
	})

	m = newManager(assets, t.TempDir(), hc, func(string, any) {})
	defer m.Stop()

	if err := m.Start(startOptions{Config: vpnCfg, Exit: "psiphon", ExitDirect: true, MTU: 1500}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tunCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("requestTun was not called")
	}
	if !exitRunningAtTun {
		t.Fatal("ExitDirect did not start before requestTun")
	}
	// After requestTun fails, fail() must stop the exit process.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m.stateName() == stateDisconnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	m.opMu.Lock()
	active := m.active
	m.opMu.Unlock()
	if active != nil {
		t.Fatal("active attempt was not cleared after requestTun failure")
	}
}

func TestRapidStartStopStateOrdering(t *testing.T) {
	proxyCfg := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed","settings":{"auth":"noauth"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]
	}`, freePort(t))

	var mu sync.Mutex
	var states []string
	m := newManager(makeTestAssetsDir(t), t.TempDir(), nil, func(event string, data any) {
		if event != "state" {
			return
		}
		mu.Lock()
		states = append(states, data.(map[string]any)["state"].(string))
		mu.Unlock()
	})
	defer m.Stop()

	for range 8 {
		if err := m.Start(startOptions{Config: proxyCfg, ProxyOnly: true}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.Stop()
	time.Sleep(50 * time.Millisecond)

	if got := m.currentState()["state"]; got != string(stateDisconnected) {
		t.Fatalf("final state = %v, want disconnected", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) == 0 || states[len(states)-1] != string(stateDisconnected) {
		t.Fatalf("last emitted state = %v, want disconnected", states)
	}
}

// A stopping attempt must not wait on its own output handlers: Psiphon's
// lineWriter calls setDetail, which needs opMu. Holding opMu across the process
// teardown stalls both timeouts and lets the next start race the exit.
func TestStopDoesNotWaitForExitOutputHandlers(t *testing.T) {
	assets := makeTestAssetsDir(t)
	psiphon := filepath.Join(assets, "bpb-psiphon")
	script := "#!/bin/sh\n" +
		"echo '{\"event\":\"ready\"}'\n" +
		"trap 'echo \"{\\\"noticeType\\\":\\\"Tunnels\\\",\\\"data\\\":{\\\"count\\\":0}}\"; exit 0' TERM\n" +
		"while :; do sleep 0.02; done\n"
	if err := os.WriteFile(psiphon, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "psiphon_config.json"), []byte(`{"NetworkID":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_PSIPHON", psiphon)

	proxyCfg := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed","settings":{"auth":"noauth"}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]
	}`, freePort(t))

	m := newManager(assets, t.TempDir(), nil, func(string, any) {})
	defer m.Stop()
	if err := m.Start(startOptions{Config: proxyCfg, ProxyOnly: true, Exit: "psiphon"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && m.stateName() != stateConnected {
		time.Sleep(10 * time.Millisecond)
	}
	if m.stateName() != stateConnected {
		t.Fatalf("state = %s, want connected", m.stateName())
	}

	start := time.Now()
	m.Stop()
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("Stop took %v; teardown waited on an output handler that needs opMu", elapsed)
	}
	if got := m.currentState()["state"]; got != string(stateDisconnected) {
		t.Fatalf("state after Stop = %v, want disconnected", got)
	}
}

// A start that a newer attempt superseded must not write the shared Psiphon
// config or spawn an exit the new attempt cannot see.
func TestSupersededAttemptDoesNotStartExit(t *testing.T) {
	assets := makeTestAssetsDir(t)
	data := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	psiphon := filepath.Join(assets, "bpb-psiphon")
	script := "#!/bin/sh\ntouch '" + marker + "'\necho '{\"event\":\"ready\"}'\ncat >/dev/null\n"
	if err := os.WriteFile(psiphon, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "psiphon_config.json"), []byte(`{"NetworkID":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_PSIPHON", psiphon)

	m := newManager(assets, data, nil, func(string, any) {})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &attempt{gen: 1, ctx: ctx, cancel: cancel}

	if err := m.startPsiphon(a, startOptions{Exit: "psiphon"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("startPsiphon for a superseded attempt = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a superseded attempt started its exit process")
	}
	if _, err := os.Stat(filepath.Join(data, "psiphon", "config.json")); !os.IsNotExist(err) {
		t.Fatal("a superseded attempt wrote the shared Psiphon config")
	}
}
