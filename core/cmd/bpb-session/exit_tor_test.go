package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRenderTorrcExit(t *testing.T) {
	got := renderTorrc(torOptions{
		dataDir: "/data/tor", geoip: "/data/geoip", geoip6: "/data/geoip6",
		logPath: "/data/tor.log", lyrebird: "/bin/lyrebird", region: "DE",
		viaXray: true, bridges: []string{"obfs4 1.2.3.4:443 key"},
	})
	for _, want := range []string{
		"DataDirectory /data/tor\n",
		"SocksPort 127.0.0.1:10829\n",
		"DNSPort 127.0.0.1:10830\n",
		"ControlPort 127.0.0.1:10831\n",
		"ExitNodes {de}\n",
		"StrictNodes 1\n",
		"Socks5Proxy 127.0.0.1:10828\n",
		"UseBridges 1\n",
		"ClientTransportPlugin snowflake exec /bin/lyrebird\n",
		"Bridge obfs4 1.2.3.4:443 key\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("torrc is missing %q:\n%s", want, got)
		}
	}
}

func TestRenderTorrcDirectHasNoUpstream(t *testing.T) {
	got := renderTorrc(torOptions{dataDir: "/d", geoip: "/g", geoip6: "/g6", logPath: "/l"})
	if strings.Contains(got, "Socks5Proxy") || strings.Contains(got, "ExitNodes") {
		t.Fatalf("direct torrc = %s", got)
	}
}

func TestSnowflakeAmpBridge(t *testing.T) {
	got := snowflakeAmpBridge("snowflake 192.0.2.1:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://old/ front=old.example ampcache=https://old-cache/")
	if strings.Contains(got, "old") {
		t.Fatalf("old rendezvous kept: %s", got)
	}
	for _, want := range []string{
		"snowflake 192.0.2.1:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72",
		"url=https://snowflake-broker.torproject.net/",
		"ampcache=https://cdn.ampproject.org/",
		"front=www.google.com",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

func TestBuiltInBridges(t *testing.T) {
	assets := t.TempDir()
	config := `{"bridges":{"obfs4":["obfs4 1.1.1.1:1 key"],"snowflake":["snowflake 1.1.1.1:1 fp"]}}`
	if err := os.WriteFile(filepath.Join(assets, "tor_pt_config.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := builtInBridges(assets, "obfs4")
	if err != nil || len(list) != 1 || list[0] != "obfs4 1.1.1.1:1 key" {
		t.Fatalf("got %v, %v", list, err)
	}
	if _, err := builtInBridges(assets, "meek"); err == nil {
		t.Fatal("a missing transport was accepted")
	}
}

func TestPsiphonConfig(t *testing.T) {
	m := newManager(t.TempDir(), t.TempDir(), nil, func(string, any) {})
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "psiphon_config.json"), []byte(`{"NetworkID":"x","EgressRegion":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.assets = assets
	raw, err := m.psiphonConfig(startOptions{ExitRegion: "NL", PsiphonConfig: `{"LimitTunnelProtocols":["FRONTED-MEEK"]}`}, "/data")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	if config["DataRootDirectory"] != "/data" || config["EgressRegion"] != "NL" {
		t.Fatalf("config = %v", config)
	}
	if config["UpstreamProxyURL"] != "socks5://127.0.0.1:10828" || config["BpbSocksListen"] != "127.0.0.1:10829" {
		t.Fatalf("proxy fields = %v", config)
	}
	if config["LimitTunnelProtocols"] == nil {
		t.Fatal("extra Psiphon settings were dropped")
	}
}

func TestTorProgress(t *testing.T) {
	cases := map[string]int{
		"650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=45 TAG=x SUMMARY=\"x\"": 45,
		"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100":           100,
		"650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED":                       0,
	}
	for line, want := range cases {
		got, ok := torProgress(line)
		if want == 0 {
			if ok {
				t.Fatalf("%q parsed as %d", line, got)
			}
			continue
		}
		if !ok || got != want {
			t.Fatalf("%q = %d, %v", line, got, ok)
		}
	}
}

func TestRenderTorrcQuotesSpecialPathsAndRejectsNewlines(t *testing.T) {
	got := renderTorrc(torOptions{
		dataDir:  `/tmp/bpb data/tor`,
		geoip:    `/tmp/bpb"geo/tor_geoip`,
		geoip6:   `/tmp/bpb\geo/tor_geoip6`,
		logPath:  `/tmp/bpb #1/tor.log`,
		lyrebird: `/opt/BPB VPN/lyrebird`,
		bridges:  []string{"obfs4 1.2.3.4:443 key"},
	})
	for _, want := range []string{
		`DataDirectory "/tmp/bpb data/tor"` + "\n",
		`GeoIPFile "/tmp/bpb\"geo/tor_geoip"` + "\n",
		`GeoIPv6File "/tmp/bpb\\geo/tor_geoip6"` + "\n",
		`Log notice file "/tmp/bpb #1/tor.log"` + "\n",
		`ClientTransportPlugin meek_lite,obfs4,webtunnel exec "/opt/BPB VPN/lyrebird"` + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("torrc missing quoted line %q:\n%s", want, got)
		}
	}
	setup := renderSetupTorrc(`/tmp/my data/tor`, `/tmp/my data/tor.log`, `/opt/my app/lyrebird`, "Bridge obfs4 1.2.3.4:443 key\n")
	if !strings.Contains(setup, `ClientTransportPlugin snowflake exec "/opt/my app/lyrebird"`+"\n") {
		t.Fatalf("setup torrc missing quoted lyrebird:\n%s", setup)
	}
	if _, err := bridgesToLines([]string{"obfs4 1.2.3.4:443 key\nControlPort 9999"}); err == nil {
		t.Fatal("bridge with embedded newline was accepted")
	}
}

func TestSetupTorReportsExitAndControlFailure(t *testing.T) {
	assets := t.TempDir()
	data := t.TempDir()
	lyrebird := filepath.Join(assets, "lyrebird")
	if err := os.WriteFile(lyrebird, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Tor prints [err] and exits 1 -> SetupTorStatus reports stopped + error.
	torFail := filepath.Join(assets, "tor-fail")
	if err := os.WriteFile(torFail, []byte("#!/bin/sh\necho 'Nov 27 00:00:00.000 [err] Failed to bind listener'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_TOR", torFail)
	t.Setenv("BPB_LYREBIRD", lyrebird)

	m := newManager(assets, data, nil, func(string, any) {})
	port, err := m.StartSetupTor([]string{"obfs4 192.0.2.1:443 key"})
	if err != nil || port != setupTorHTTPPort {
		t.Fatalf("StartSetupTor = (%d, %v)", port, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := m.SetupTorStatus()
		if st["running"] == false {
			errMsg, _ := st["error"].(string)
			if !strings.Contains(errMsg, "Failed to bind listener") {
				t.Fatalf("error = %q, want [err] message", errMsg)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := m.SetupTorStatus(); st["running"] != false {
		t.Fatalf("SetupTorStatus stayed running after exit: %v", st)
	}

	// 2. Tor writes an invalid control cookie -> followTorControl fails, stops Tor, sets running=false.
	torBadCookie := filepath.Join(assets, "tor-bad-cookie")
	script := "#!/bin/sh\nmkdir -p \"" + filepath.Join(data, "tor-setup", "data") + "\"\n" +
		"printf 'short' > \"" + filepath.Join(data, "tor-setup", "data", "control_auth_cookie") + "\"\n" +
		"sleep 10\n"
	// Note: openTorControl waits for size==32; write 32 bytes so it connects or fails on dial/auth.
	script = "#!/bin/sh\nmkdir -p \"" + filepath.Join(data, "tor-setup", "data") + "\"\n" +
		"python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((\"127.0.0.1\",10841)); s.listen(1); open(\"" +
		filepath.Join(data, "tor-setup", "data", "control_auth_cookie") +
		"\",\"wb\").write(b\"A\"*32); c,_=s.accept(); c.sendall(b\"515 Bad auth\\r\\n\"); time.sleep(10)'\n"
	if err := os.WriteFile(torBadCookie, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_TOR", torBadCookie)
	if _, err := m.StartSetupTor([]string{"obfs4 192.0.2.1:443 key"}); err != nil {
		t.Fatalf("StartSetupTor bad cookie: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	var final map[string]any
	for time.Now().Before(deadline) {
		final = m.SetupTorStatus()
		if final["running"] == false && final["error"] != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	m.StopSetupTor()
	if final["running"] != false || final["error"] == nil {
		t.Fatalf("control auth failure left bad status: %v", final)
	}
}

// The same ownership rule for Tor: a superseded attempt must not rewrite the
// shared torrc or leave a Tor process behind.
func TestSupersededTorAttemptDoesNotStartOrWriteConfig(t *testing.T) {
	assets := makeTestAssetsDir(t)
	data := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	tor := filepath.Join(assets, "tor")
	script := "#!/bin/sh\ntouch '" + marker + "'\nsleep 5\n"
	if err := os.WriteFile(tor, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BPB_TOR", tor)

	m := newManager(assets, data, nil, func(string, any) {})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &attempt{gen: 1, ctx: ctx, cancel: cancel}

	if err := m.startTor(a, startOptions{Exit: "tor"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("startTor for a superseded attempt = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a superseded attempt started its Tor process")
	}
	if _, err := os.Stat(filepath.Join(data, "tor", "torrc")); !os.IsNotExist(err) {
		t.Fatal("a superseded attempt wrote the shared torrc")
	}
}
