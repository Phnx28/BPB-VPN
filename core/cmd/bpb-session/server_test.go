package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testClient struct {
	t      *testing.T
	conn   *net.UnixConn
	reader *bufio.Reader
	id     int
	events []map[string]any
}

func startTestSession(t *testing.T) (*testClient, func()) {
	t.Helper()
	assets := t.TempDir()
	for _, name := range geoFiles {
		if err := os.WriteFile(filepath.Join(assets, name), []byte("test "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(assets, "tor_pt_config.json"),
		[]byte(`{"bridges":{"obfs4":["obfs4 192.0.2.1:443 key"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "psiphon_config.json"),
		[]byte(`{"NetworkID":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "session.sock")
	done := make(chan error, 1)
	go func() {
		done <- run(config{Socket: socket, Assets: assets, Data: data})
	}()

	var conn *net.UnixConn
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err == nil {
			conn = c
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		select {
		case err := <-done:
			t.Fatalf("session exited before its socket: %v", err)
		default:
		}
		t.Fatal("session socket did not appear")
	}
	c := &testClient{t: t, conn: conn, reader: bufio.NewReader(conn)}
	c.expectInitialState()

	return c, func() {
		_ = conn.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("session exited with %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("session did not exit after the client disconnected")
		}
	}
}

func (c *testClient) read() map[string]any {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	line, err := c.reader.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		c.t.Fatalf("decode %q: %v", line, err)
	}
	return m
}

func (c *testClient) call(method string, args any) map[string]any {
	c.t.Helper()
	c.id++
	id := c.id
	req := map[string]any{"id": id, "method": method}
	if args != nil {
		req["args"] = args
	}
	line, _ := json.Marshal(req)
	if _, err := c.conn.Write(append(line, '\n')); err != nil {
		c.t.Fatal(err)
	}
	for {
		m := c.read()
		if _, ok := m["event"]; ok {
			c.events = append(c.events, m)
			continue
		}
		if int(m["id"].(float64)) != id {
			c.t.Fatalf("reply id %v, want %d", m["id"], id)
		}
		return m
	}
}

func (c *testClient) result(method string, args any) any {
	c.t.Helper()
	m := c.call(method, args)
	if e, ok := m["error"]; ok {
		c.t.Fatalf("%s: %v", method, e)
	}
	return m["result"]
}

func (c *testClient) expectInitialState() {
	c.t.Helper()
	m := c.read()
	if m["event"] != "state" {
		c.t.Fatalf("first message = %v", m)
	}
	data := m["data"].(map[string]any)
	if data["state"] != "disconnected" {
		c.t.Fatalf("initial state = %v", data)
	}
}

func (c *testClient) waitState(state string) map[string]any {
	c.t.Helper()
	for i, m := range c.events {
		if m["event"] != "state" {
			continue
		}
		data := m["data"].(map[string]any)
		if data["state"] == state {
			c.events = append(c.events[:i], c.events[i+1:]...)
			return data
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		m := c.read()
		if m["event"] != "state" {
			c.events = append(c.events, m)
			continue
		}
		data := m["data"].(map[string]any)
		if data["state"] == state {
			return data
		}
		if data["state"] == "disconnected" {
			c.t.Fatalf("disconnected while waiting for %s: %v", state, data)
		}
	}
	c.t.Fatalf("state %s did not arrive", state)
	return nil
}

func TestSessionProtocol(t *testing.T) {
	c, stop := startTestSession(t)
	defer stop()

	if got := c.result("prepare", map[string]any{"vpn": true}); got != true {
		t.Fatalf("prepare = %v", got)
	}
	if got := c.result("supportsAppendHttpProxy", nil); got != false {
		t.Fatalf("supportsAppendHttpProxy = %v", got)
	}
	state := c.result("state", nil).(map[string]any)
	if state["state"] != "disconnected" {
		t.Fatalf("state = %v", state)
	}

	c.result("clearLog", nil)
	if got := c.result("readLog", map[string]any{"log": "xray"}); got != "" {
		t.Fatalf("empty log = %q", got)
	}
	sizes := c.result("logSizes", nil).(map[string]any)
	for _, name := range allLogs {
		if _, ok := sizes[name]; !ok {
			t.Fatalf("logSizes is missing %s: %v", name, sizes)
		}
	}

	if got := c.result("mitmCaExists", nil); got != false {
		t.Fatalf("mitmCaExists = %v", got)
	}
	c.result("saveMitmCa", map[string]any{"cert": "CERT", "key": "KEY"})
	if got := c.result("mitmCaExists", nil); got != true {
		t.Fatalf("mitmCaExists after save = %v", got)
	}
	path, _ := c.result("installMitmCa", nil).(string)
	if want := "bpb-cert.crt"; path == "" || filepath.Base(path) != want {
		t.Fatalf("installMitmCa = %q", path)
	}

	geo := []byte("new geo data")
	sum := sha256.Sum256(geo)
	hash := hex.EncodeToString(sum[:])
	bad := c.call("saveGeoAssets", map[string]any{"files": map[string]any{
		"geoip.dat": map[string]any{"data": base64.StdEncoding.EncodeToString(geo), "sha256": "bad"},
	}})
	if _, ok := bad["error"]; !ok {
		t.Fatalf("a bad checksum was accepted: %v", bad)
	}
	c.result("saveGeoAssets", map[string]any{"files": map[string]any{
		"geoip.dat": map[string]any{"data": base64.StdEncoding.EncodeToString(geo), "sha256": hash},
	}})

	dns := c.result("checkDns", map[string]any{"request": `{"type":"bogus"}`})
	if dns != `{"ok":false}` {
		t.Fatalf("checkDns = %v", dns)
	}
	if got := c.result("trafficStats", nil); got != nil {
		t.Fatalf("trafficStats while disconnected = %v", got)
	}
	versions := c.result("versions", nil).(map[string]any)
	if _, ok := versions["xray"]; !ok {
		t.Fatalf("versions = %v", versions)
	}
	info := c.result("appInfo", nil).(map[string]any)
	if info["version"] != "" {
		t.Fatalf("appInfo = %v", info)
	}

	unknown := c.call("notAMethod", nil)
	if _, ok := unknown["error"]; !ok {
		t.Fatalf("unknown method was accepted: %v", unknown)
	}
}

func TestSessionVPNProxyStartStop(t *testing.T) {
	c, stop := startTestSession(t)
	defer stop()

	port := freePort(t)
	config := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed",
			"settings":{"auth":"noauth","udp":true}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}]
	}`, port)

	c.result("start", map[string]any{
		"config": config, "proxyOnly": true, "mtu": 1500, "remark": "test",
	})
	connected := c.waitState("connected")
	if connected["connectedAt"].(float64) == 0 {
		t.Fatalf("connectedAt = %v", connected)
	}
	stats := c.result("trafficStats", nil)
	if stats == nil {
		t.Fatal("trafficStats is nil while connected")
	}
	statsMap := stats.(map[string]any)
	for _, key := range []string{"proxyUp", "proxyDown", "proxyUpTotal", "proxyDownTotal"} {
		if _, ok := statsMap[key]; !ok {
			t.Fatalf("trafficStats is missing %s: %v", key, statsMap)
		}
	}

	c.result("stop", nil)
	c.waitState("disconnected")
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestProxyE2E sends a real HTTP request through Xray's mixed inbound and a
// freedom outbound. It proves the desktop proxy path, not just that Xray starts.
func TestProxyE2E(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxied "+r.URL.Path)
	}))
	defer upstream.Close()

	c, stop := startTestSession(t)
	defer stop()

	port := freePort(t)
	config := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":%d,"protocol":"mixed",
			"settings":{"auth":"noauth","udp":true}}],
		"outbounds":[{"protocol":"freedom","tag":"direct"}]
	}`, port)
	c.result("start", map[string]any{
		"config": config, "proxyOnly": true, "mtu": 1500, "remark": "proxy-e2e",
	})
	c.waitState("connected")

	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   15 * time.Second,
	}
	resp, err := client.Get(upstream.URL + "/through")
	if err != nil {
		t.Fatalf("request through the proxy: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "proxied /through" {
		t.Fatalf("body = %q", body)
	}

	c.result("stop", nil)
	c.waitState("disconnected")
}
