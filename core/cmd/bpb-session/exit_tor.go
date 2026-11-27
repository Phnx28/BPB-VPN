package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	exitUpstreamPort = 10828
	exitSocksPort    = 10829
	exitDNSPort      = 10830
	exitControlPort  = 10831
)

type torOptions struct {
	dataDir     string
	geoip       string
	geoip6      string
	logPath     string
	lyrebird    string
	region      string
	viaXray     bool
	bridges     []string
	controlPort int
}

// startExit starts the configured Psiphon or Tor exit and blocks until it is
// ready. Tor's control port reports readiness; Psiphon's {"event":"ready"} does.
func (m *manager) startExit(a *attempt, o startOptions) error {
	switch o.Exit {
	case "tor":
		return m.startTor(a, o)
	case "psiphon":
		return m.startPsiphon(a, o)
	case "", "ssh":
		return nil
	}
	return fmt.Errorf("unknown exit %q", o.Exit)
}

func (m *manager) startTor(a *attempt, o startOptions) error {
	binary := torBinary(m.assets)
	if binary == "" {
		return errors.New("Tor is not installed: add tor and lyrebird to the BPB bundle")
	}
	if strings.ContainsAny(o.ExitRegion, "\r\n{}") {
		return fmt.Errorf("invalid exit region %q", o.ExitRegion)
	}
	bridges, err := m.torBridgeLines(o)
	if err != nil {
		return err
	}
	if len(bridges) > 0 {
		if _, err := bridgesToLines(bridges); err != nil {
			return err
		}
	}
	var lyrebird string
	if len(bridges) > 0 {
		if lyrebird = lyrebirdBinary(m.assets); lyrebird == "" {
			return errors.New("lyrebird is required for Tor bridges")
		}
	}

	dir := filepath.Join(m.data, "tor")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	geoip := filepath.Join(m.data, "tor_geoip")
	geoip6 := filepath.Join(m.data, "tor_geoip6")
	logPath := m.logs.path(logTor)
	if err := validateTorPaths(dataDir, geoip, geoip6, logPath, lyrebird); err != nil {
		return err
	}
	cookie := filepath.Join(dataDir, "control_auth_cookie")
	torrc := filepath.Join(dir, "torrc")
	conf := renderTorrc(torOptions{
		dataDir:     dataDir,
		geoip:       geoip,
		geoip6:      geoip6,
		logPath:     logPath,
		lyrebird:    lyrebird,
		region:      o.ExitRegion,
		viaXray:     !o.ExitDirect,
		bridges:     bridges,
		controlPort: exitControlPort,
	})

	via := ""
	if len(bridges) > 0 {
		via = " via " + o.TorBridge + " bridges"
	}
	m.logs.append(logTor, "starting, region "+orFastest(o.ExitRegion)+via)
	m.setDetail(a, "Tor · Bootstrapped 0%")

	last := &errorBox{}
	sink := &lineWriter{line: func(line string) {
		fmt.Fprintln(os.Stderr, "tor: "+line)
		if _, after, ok := strings.Cut(line, "[err]"); ok {
			last.set(strings.TrimSpace(after))
		}
	}}
	cmd := exec.Command(binary, "-f", torrc)
	cmd.Dir = dir
	cmd.Stdout = sink
	cmd.Stderr = sink
	p, err := m.startCurrentExit(a, func() (*process, error) {
		_ = os.Remove(cookie)
		if err := os.WriteFile(torrc, []byte(conf), 0o600); err != nil {
			return nil, err
		}
		p, err := startProcess(cmd, nil, func(msg string) {
			m.fail(a, fmt.Errorf("Tor %s", msg))
		})
		if err != nil {
			return nil, fmt.Errorf("start Tor: %w", err)
		}
		return p, nil
	})
	if err != nil {
		return err
	}

	ready := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(ready) }) }
	failure := make(chan error, 1)
	go followTorControl(a.ctx, p.done, cookie, exitControlPort, func(progress int) {
		m.setDetail(a, fmt.Sprintf("Tor · Bootstrapped %d%%", progress))
	}, func(status string) {
		switch status {
		case "reconnecting":
			m.setDetail(a, "Tor · Reconnecting…")
		case "reconnected":
			m.setDetail(a, "")
		}
	}, markReady, failure)

	select {
	case <-a.ctx.Done():
		p.stop()
		return a.ctx.Err()
	case <-ready:
		if a.ctx.Err() != nil {
			p.stop()
			return a.ctx.Err()
		}
		m.logs.append(logTor, "connected")
		return nil
	case err := <-failure:
		p.stop()
		return err
	case <-p.done:
		msg := last.get()
		if msg == "" {
			msg = "could not connect"
		}
		return errors.New("Tor: " + msg)
	}
}

func orFastest(region string) string {
	if region == "" {
		return "fastest"
	}
	return region
}

func validateTorPaths(paths ...string) error {
	for _, p := range paths {
		if strings.ContainsAny(p, "\r\n\x00") {
			return errors.New("invalid control character in Tor path")
		}
	}
	return nil
}

func torQuote(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"\\#") {
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
		return `"` + r.Replace(s) + `"`
	}
	return s
}

func renderTorrc(o torOptions) string {
	controlPort := o.controlPort
	if controlPort == 0 {
		controlPort = exitControlPort
	}
	lines := []string{
		"DataDirectory " + torQuote(o.dataDir),
		"SocksPort 127.0.0.1:" + strconv.Itoa(exitSocksPort),
		"DNSPort 127.0.0.1:" + strconv.Itoa(exitDNSPort),
		"GeoIPFile " + torQuote(o.geoip),
		"GeoIPv6File " + torQuote(o.geoip6),
		"ControlPort 127.0.0.1:" + strconv.Itoa(controlPort),
		"CookieAuthentication 1",
		"Log notice file " + torQuote(o.logPath),
		"ClientOnly 1",
		"AvoidDiskWrites 1",
		"__OwningControllerProcess " + strconv.Itoa(os.Getpid()),
	}
	if o.region != "" {
		lines = append(lines, "ExitNodes {"+strings.ToLower(o.region)+"}", "StrictNodes 1")
	}
	if o.viaXray {
		lines = append(lines, "Socks5Proxy 127.0.0.1:"+strconv.Itoa(exitUpstreamPort))
	}
	if len(o.bridges) > 0 {
		lines = append(lines,
			"UseBridges 1",
			"ClientTransportPlugin meek_lite,obfs4,webtunnel exec "+torQuote(o.lyrebird),
			"ClientTransportPlugin snowflake exec "+torQuote(o.lyrebird),
		)
		for _, bridge := range o.bridges {
			lines = append(lines, "Bridge "+bridge)
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func (m *manager) torBridgeLines(o startOptions) ([]string, error) {
	if !o.ExitDirect || o.TorBridge == "" || o.TorBridge == "direct" {
		return nil, nil
	}
	switch o.TorBridge {
	case "custom":
		if len(o.TorCustom) == 0 {
			return nil, errors.New("No custom bridges")
		}
		return o.TorCustom, nil
	case "snowflake-amp":
		lines, err := builtInBridges(m.assets, "snowflake")
		if err != nil {
			return nil, err
		}
		out := make([]string, len(lines))
		for i, line := range lines {
			out[i] = snowflakeAmpBridge(line)
		}
		return out, nil
	default:
		return builtInBridges(m.assets, o.TorBridge)
	}
}

func builtInBridges(assets, transport string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(assets, "tor_pt_config.json"))
	if err != nil {
		return nil, fmt.Errorf("read built-in bridges: %w", err)
	}
	var config struct {
		Bridges map[string][]string `json:"bridges"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, fmt.Errorf("read built-in bridges: %w", err)
	}
	list := config.Bridges[transport]
	if len(list) == 0 {
		return nil, fmt.Errorf("no built-in %s bridges", transport)
	}
	return list, nil
}

// snowflakeAmpBridge rewrites a Snowflake line to use the AMP cache rendezvous.
func snowflakeAmpBridge(bridge string) string {
	var kept []string
	for _, field := range strings.Fields(bridge) {
		key := field
		if i := strings.IndexByte(field, '='); i >= 0 {
			key = field[:i]
		}
		switch key {
		case "url", "front", "fronts", "ampcache":
			continue
		}
		kept = append(kept, field)
	}
	return strings.Join(kept, " ") +
		" url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ front=www.google.com"
}

// followTorControl follows bootstrap progress and circuit state. It closes
// ready at 100% and reports a failure only before that.
func followTorControl(ctx context.Context, processDone <-chan struct{}, cookie string, port int, onProgress func(int), onStatus func(string), ready func(), failure chan<- error) {
	conn, err := openTorControl(ctx, processDone, cookie, port)
	if err != nil {
		if ctx.Err() == nil {
			select {
			case failure <- err:
			default:
			}
		}
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{})
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	send := func(line string) error {
		if _, err := writer.WriteString(line + "\r\n"); err != nil {
			return err
		}
		return writer.Flush()
	}
	hexCookie, err := readCookieHex(cookie)
	if err != nil {
		failure <- err
		return
	}
	if err := send("AUTHENTICATE " + hexCookie); err != nil {
		failure <- err
		return
	}
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "250") {
		failure <- fmt.Errorf("control port login failed: %s", strings.TrimSpace(line))
		return
	}
	if err := send("SETEVENTS STATUS_CLIENT"); err != nil {
		failure <- err
		return
	}
	if line, err = reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250") {
		failure <- fmt.Errorf("control port events failed: %s", strings.TrimSpace(line))
		return
	}
	if err := send("GETINFO status/bootstrap-phase"); err != nil {
		failure <- err
		return
	}

	connected := false
	lost := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if !connected && ctx.Err() == nil {
				select {
				case <-processDone:
				default:
					select {
					case failure <- fmt.Errorf("Tor control port closed: %w", err):
					default:
					}
				}
			}
			return
		}
		switch {
		case strings.Contains(line, " BOOTSTRAP "):
			progress, ok := torProgress(line)
			if !ok {
				continue
			}
			if progress >= 100 {
				if !connected {
					connected = true
					ready()
				}
			} else if !connected {
				onProgress(progress)
			}
		case strings.Contains(line, "CIRCUIT_NOT_ESTABLISHED"):
			if connected && !lost {
				lost = true
				onStatus("reconnecting")
			}
		case strings.Contains(line, "CIRCUIT_ESTABLISHED"):
			if lost {
				lost = false
				onStatus("reconnected")
			}
		}
	}
}

func torProgress(line string) (int, bool) {
	i := strings.Index(line, "PROGRESS=")
	if i < 0 {
		return 0, false
	}
	rest := line[i+len("PROGRESS="):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:end])
	return n, err == nil
}

func readCookieHex(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read Tor's control cookie: %w", err)
	}
	if len(b) != 32 {
		return "", errors.New("Tor's control cookie is not ready")
	}
	return hex.EncodeToString(b), nil
}

func openTorControl(ctx context.Context, processDone <-chan struct{}, cookie string, port int) (net.Conn, error) {
	for {
		if fi, err := os.Stat(cookie); err == nil && fi.Size() == 32 {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
			if err == nil {
				return conn, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-processDone:
			return nil, errors.New("Tor stopped before its control port opened")
		case <-time.After(200 * time.Millisecond):
		}
	}
}
