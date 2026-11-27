package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"bpb/core/xray"
)

const (
	defaultTestURL = "https://www.gstatic.com/generate_204"
	browserAddr    = "127.0.0.1:10832"
)

type vpnState string

const (
	stateDisconnected  vpnState = "disconnected"
	stateConnecting    vpnState = "connecting"
	stateConnected     vpnState = "connected"
	stateDisconnecting vpnState = "disconnecting"
)

type startOptions struct {
	Config          string
	Remark          string
	PerAppMode      string
	Apps            []string
	MTU             int
	AppendHTTPProxy bool
	ProxyOnly       bool
	Exit            string
	ExitDirect      bool
	ExitRegion      string
	TorBridge       string
	TorCustom       []string
	PsiphonConfig   string
	SSHConfig       string
	BrowserDialer   bool
	Verify          bool
}

type attempt struct {
	gen          int
	ctx          context.Context
	cancel       context.CancelFunc
	tickerStop   context.CancelFunc
	exit         *process
	tunRequested bool
	dnsWarning   string
}

type manager struct {
	assets      string
	data        string
	logs        *logs
	emit        func(event string, data any)
	helper      *helperClient
	resolveHost func(ctx context.Context, host string) ([]net.IPAddr, error)

	// opMu serializes starts, stops, attempt ownership and state transitions.
	opMu        sync.Mutex
	gen         int
	active      *attempt
	pendingDown bool

	// lifecycleMu serializes a whole start, stop or failure, so a new attempt
	// never starts while the previous exit process is still being torn down.
	lifecycleMu sync.Mutex

	// stateMu guards the fields the app reads.
	stateMu     sync.Mutex
	state       vpnState
	errText     string
	detail      string
	dnsWarning  string
	connectedAt int64

	controller      *xray.Controller
	scanner         *xray.ScannerBridge
	scannerReserved bool

	envMu sync.Mutex

	setupOpMu sync.Mutex
	setupMu   sync.Mutex
	setupTor  *torSetup

	trafficMu sync.Mutex
	traffic   trafficMeter
}

func newManager(assets, data string, helper *helperClient, emit func(string, any)) *manager {
	return &manager{
		assets:      assets,
		data:        data,
		logs:        newLogs(data),
		emit:        emit,
		helper:      helper,
		resolveHost: net.DefaultResolver.LookupIPAddr,
		state:       stateDisconnected,
		controller:  xray.NewController(),
		scanner:     xray.NewScannerBridge(),
	}
}

func (m *manager) initEnv() error {
	m.envMu.Lock()
	defer m.envMu.Unlock()
	if err := copyAssets(m.assets, m.data); err != nil {
		return err
	}
	xray.InitEnv(m.data)
	return nil
}

func (m *manager) currentState() map[string]any {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.stateLocked()
}

func (m *manager) stateLocked() map[string]any {
	return map[string]any{
		"state":       string(m.state),
		"error":       nullable(m.errText),
		"connectedAt": m.connectedAt,
		"detail":      nullable(m.detail),
		"dnsWarning":  nullable(m.dnsWarning),
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (m *manager) setStateLocked(s vpnState, errText, dnsWarning string) {
	m.stateMu.Lock()
	m.state = s
	m.errText = errText
	m.detail = ""
	m.dnsWarning = dnsWarning
	if s == stateConnected && m.connectedAt == 0 {
		m.connectedAt = time.Now().UnixMilli()
	}
	if s == stateDisconnected {
		m.connectedAt = 0
	}
	snap := m.stateLocked()
	m.stateMu.Unlock()
	m.emit("state", snap)
}

func (m *manager) setDetail(a *attempt, text string) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if !m.isCurrentLocked(a) {
		return
	}
	m.setDetailLocked(text)
}

func (m *manager) setDetailLocked(text string) {
	m.stateMu.Lock()
	if m.detail == text {
		m.stateMu.Unlock()
		return
	}
	m.detail = text
	snap := m.stateLocked()
	m.stateMu.Unlock()
	m.emit("state", snap)
}

func (m *manager) setDNSWarningLocked(warning string) {
	m.stateMu.Lock()
	if m.dnsWarning == warning {
		m.stateMu.Unlock()
		return
	}
	m.dnsWarning = warning
	snap := m.stateLocked()
	m.stateMu.Unlock()
	m.emit("state", snap)
}

func (m *manager) setAttemptState(a *attempt, s vpnState, errText string) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if !m.isCurrentLocked(a) {
		return
	}
	m.setStateLocked(s, errText, a.dnsWarning)
}

func (m *manager) stateName() vpnState {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.state
}

func (m *manager) Start(o startOptions) error {
	if strings.TrimSpace(o.Config) == "" {
		return errors.New("config is required")
	}
	var probe map[string]any
	if err := json.Unmarshal([]byte(o.Config), &probe); err != nil {
		return fmt.Errorf("config is not a JSON object: %w", err)
	}
	if o.MTU == 0 {
		o.MTU = 1500
	}
	switch o.PerAppMode {
	case "", "off", "include", "exclude":
	default:
		return fmt.Errorf("unknown per-app mode %q", o.PerAppMode)
	}
	if o.PerAppMode == "include" || o.PerAppMode == "exclude" {
		return errors.New("per-app routing is not supported by the Linux backend; use full-device VPN or proxy mode")
	}
	if o.Exit != "" && o.Exit != "psiphon" && o.Exit != "tor" && o.Exit != "ssh" {
		return fmt.Errorf("unknown exit %q", o.Exit)
	}
	if !o.ProxyOnly && m.helper == nil {
		return errors.New("VPN mode needs bpb-net: start bpb-session through pkexec")
	}
	if !o.ProxyOnly {
		if _, err := tunName(o.Config); err != nil {
			return err
		}
		if err := validateVPNSafety(o.Config); err != nil {
			return err
		}
	}
	if o.Exit == "ssh" && strings.TrimSpace(o.SSHConfig) == "" {
		return errors.New("SSH is not configured")
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.opMu.Lock()
	if m.scannerReserved {
		m.opMu.Unlock()
		return errors.New("stop the scanner before starting the VPN")
	}
	dying := m.stopLocked()
	m.gen++
	ctx, cancel := context.WithCancel(context.Background())
	a := &attempt{gen: m.gen, ctx: ctx, cancel: cancel}
	m.active = a
	m.stateMu.Lock()
	m.connectedAt = 0
	m.stateMu.Unlock()
	m.setStateLocked(stateConnecting, "", "")
	m.opMu.Unlock()

	// Finish the previous attempt's teardown before this one spawns an exit:
	// they share the Tor/Psiphon ports and config files.
	stopProcess(dying)
	go m.connect(a, o)
	return nil
}

func (m *manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.opMu.Lock()
	if m.active != nil {
		m.active.cancel()
	}
	m.gen++
	if m.stateName() != stateDisconnected {
		m.setStateLocked(stateDisconnecting, "", "")
	}
	dying := m.stopLocked()
	m.opMu.Unlock()
	stopProcess(dying)
	m.opMu.Lock()
	m.setStateLocked(stateDisconnected, "", "")
	m.opMu.Unlock()
}

// stopLocked detaches the active attempt and stops the shared services. It
// returns the exit process, which the caller stops after unlocking opMu: the
// wait for the process must not hold the lock its own output handlers need.
func (m *manager) stopLocked() *process {
	var dying *process
	needDown := m.pendingDown
	if a := m.active; a != nil {
		if a.tunRequested {
			needDown = true
		}
		a.cancel()
		if a.tickerStop != nil {
			a.tickerStop()
			a.tickerStop = nil
		}
		dying = a.exit
		a.exit = nil
		m.active = nil
	}
	xray.SetBrowserDialer("")
	if m.controller.IsRunning() {
		_ = m.controller.Stop()
	}
	if m.helper != nil && needDown {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := m.helper.down(ctx)
		cancel()
		if err != nil && !strings.Contains(err.Error(), "stopped") {
			m.pendingDown = true
			// The helper exits when this session exits and rolls back then.
			m.logs.append(logXray, "tunnel rollback pending: "+err.Error())
		} else {
			m.pendingDown = false
		}
	}
	m.trafficMu.Lock()
	m.traffic.reset()
	m.trafficMu.Unlock()
	return dying
}

func stopProcess(p *process) {
	if p != nil {
		p.stop()
	}
}

func (m *manager) fail(a *attempt, err error) {
	if err == nil {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.opMu.Lock()
	if a == nil || a != m.active {
		m.opMu.Unlock()
		return
	}
	a.cancel()
	dying := m.stopLocked()
	m.opMu.Unlock()
	stopProcess(dying)
	// Report the failure only after the exit is gone, so nothing observes a
	// disconnected state while its process still runs.
	m.opMu.Lock()
	m.setStateLocked(stateDisconnected, err.Error(), "")
	m.opMu.Unlock()
}

func (m *manager) isCurrentLocked(a *attempt) bool {
	return a != nil && a == m.active && a.ctx.Err() == nil
}

func (m *manager) isCurrent(a *attempt) bool {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.isCurrentLocked(a)
}

func (m *manager) connect(a *attempt, o startOptions) {
	config, err := attachLogs(o.Config, m.logs.path(logXray))
	if err != nil {
		m.fail(a, err)
		return
	}
	if err := m.initEnv(); err != nil {
		m.fail(a, err)
		return
	}
	m.opMu.Lock()
	if !m.isCurrentLocked(a) {
		m.opMu.Unlock()
		return
	}
	m.logs.clear()
	m.opMu.Unlock()

	sshDialHost, err := m.prepareSSHDialHost(a.ctx, o.SSHConfig, !o.ProxyOnly)
	if err != nil {
		m.fail(a, err)
		return
	}
	m.opMu.Lock()
	if !m.isCurrentLocked(a) {
		m.opMu.Unlock()
		return
	}
	if err := m.controller.ConfigureSSH(o.SSHConfig); err != "" {
		m.opMu.Unlock()
		m.fail(a, errors.New(err))
		return
	}
	m.opMu.Unlock()

	// Standalone Tor/Psiphon (ExitDirect) connect over the physical network and
	// would deadlock on 127.0.0.53 if systemd-resolved takeover ran before they bootstrap.
	if o.Exit != "" && o.Exit != "ssh" && o.ExitDirect {
		if err := m.startExit(a, o); err != nil {
			m.fail(a, err)
			return
		}
	}

	fd := -1
	var tun tunResult
	if !o.ProxyOnly {
		dev, err := tunName(o.Config)
		if err != nil {
			m.fail(a, err)
			return
		}
		m.opMu.Lock()
		if !m.isCurrentLocked(a) {
			m.opMu.Unlock()
			return
		}
		a.tunRequested = true
		m.setDetailLocked("Waiting for the BPB helper…")
		m.opMu.Unlock()
		fd, tun, err = m.helper.requestTun(a.ctx, tunRequest{
			Dev: dev, MTU: o.MTU, PID: os.Getpid(),
		})
		if err != nil {
			m.fail(a, err)
			return
		}
	}

	m.opMu.Lock()
	if !m.isCurrentLocked(a) {
		m.opMu.Unlock()
		closeFdIfOpen(fd)
		return
	}
	if !o.ProxyOnly && tun.DNSCapture == "" {
		// Not fatal: the tunnel still carries traffic, but name lookups may
		// use the physical link's resolver. Surface it in state and log.
		reason := tun.DNSWarning
		if reason == "" {
			reason = "systemd-resolved was not found"
		}
		warning := "DNS is not captured (" + reason + "): the system resolver is not routed through the tunnel"
		m.logs.append(logXray, warning)
		a.dnsWarning = warning
		m.setDNSWarningLocked(warning)
	}
	if o.BrowserDialer {
		xray.SetBrowserDialer(browserAddr)
		m.emit("browser", map[string]any{"url": "http://" + browserAddr + "/"})
	}
	tunFD := int32(0)
	if !o.ProxyOnly {
		tunFD = int32(fd)
	}
	if err := m.controller.StartWithSSHDialHost(config, tunFD, sshDialHost); err != nil {
		closeFdIfOpen(fd)
		m.opMu.Unlock()
		m.fail(a, err)
		return
	}
	m.opMu.Unlock()

	if o.Exit != "" && o.Exit != "ssh" && !o.ExitDirect {
		if err := m.startExit(a, o); err != nil {
			m.fail(a, err)
			return
		}
	}
	m.onStarted(a, o.Verify)
}

func (m *manager) prepareSSHDialHost(ctx context.Context, sshConfig string, resolve bool) (string, error) {
	if !resolve || strings.TrimSpace(sshConfig) == "" {
		return "", nil
	}
	var cfg struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal([]byte(sshConfig), &cfg); err != nil {
		return "", fmt.Errorf("SSH settings: %w", err)
	}
	host := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if host == "" {
		return "", nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", nil
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := m.resolveHost(rctx, host)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses returned")
		}
		return "", fmt.Errorf("resolve SSH host %q: %w", host, err)
	}
	for _, addr := range addrs {
		if ip4 := addr.IP.To4(); ip4 != nil {
			return ip4.String(), nil
		}
	}
	return addrs[0].IP.String(), nil
}

func (m *manager) onStarted(a *attempt, verify bool) {
	m.opMu.Lock()
	if !m.isCurrentLocked(a) {
		m.opMu.Unlock()
		return
	}
	m.startTickerLocked(a)
	if !verify {
		m.setStateLocked(stateConnected, "", a.dnsWarning)
		m.opMu.Unlock()
		return
	}
	m.setStateLocked(stateConnecting, "", a.dnsWarning)
	m.setDetailLocked("Checking connection…")
	m.opMu.Unlock()
	go m.verifyLoop(a)
}

func (m *manager) verifyLoop(a *attempt) {
	delay := time.Duration(0)
	for attemptIdx := 0; ; attemptIdx++ {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-a.ctx.Done():
				timer.Stop()
				return
			}
		}
		if a.ctx.Err() != nil || !m.isCurrent(a) {
			return
		}
		if attemptIdx > 0 {
			m.opMu.Lock()
			if !m.isCurrentLocked(a) {
				m.opMu.Unlock()
				return
			}
			m.setStateLocked(stateConnecting, "", a.dnsWarning)
			m.setDetailLocked("Checking connection…")
			m.opMu.Unlock()
		}
		ms, err := m.controller.MeasureDelay(defaultTestURL)
		if a.ctx.Err() != nil || !m.isCurrent(a) {
			return
		}
		if err == nil && ms >= 0 {
			m.setAttemptState(a, stateConnected, "")
			return
		}
		m.setDetail(a, "Failed · Retrying…")
		delay = retryDelay(attemptIdx)
	}
}

func retryDelay(attempt int) time.Duration {
	seconds := 2 << min(attempt, 4)
	if seconds > 30 {
		seconds = 30
	}
	return time.Duration(seconds) * time.Second
}

func (m *manager) startTickerLocked(a *attempt) {
	if !m.isCurrentLocked(a) {
		return
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.tickerStop = cancel
	m.trafficMu.Lock()
	m.traffic.reset()
	m.trafficMu.Unlock()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				switch m.stateName() {
				case stateConnected, stateConnecting:
					raw := m.controller.OutboundTraffic()
					m.trafficMu.Lock()
					m.traffic.sample(raw)
					m.trafficMu.Unlock()
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (m *manager) trafficStats() any {
	if m.stateName() != stateConnected {
		return nil
	}
	m.trafficMu.Lock()
	defer m.trafficMu.Unlock()
	return map[string]any{
		"proxyUp":        m.traffic.rate.proxyUp,
		"proxyDown":      m.traffic.rate.proxyDown,
		"directUp":       m.traffic.rate.directUp,
		"directDown":     m.traffic.rate.directDown,
		"proxyUpTotal":   m.traffic.total.proxyUp,
		"proxyDownTotal": m.traffic.total.proxyDown,
	}
}

type trafficSample struct {
	proxyUp, proxyDown, directUp, directDown int64
}

type trafficMeter struct {
	rate  trafficSample
	total trafficSample
}

func (t *trafficMeter) reset() { t.rate, t.total = trafficSample{}, trafficSample{} }

func (t *trafficMeter) sample(raw string) {
	var s trafficSample
	for _, entry := range strings.Split(raw, ";") {
		parts := strings.Split(entry, ",")
		if len(parts) != 3 {
			continue
		}
		tag, dir := parts[0], parts[1]
		if tag == "block" || tag == "dns-out" || tag == "exit" ||
			strings.HasPrefix(tag, "chain-") || strings.HasPrefix(tag, "redirect-out-") {
			continue
		}
		bytes, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			continue
		}
		up := dir == "uplink"
		if dir != "uplink" && dir != "downlink" {
			continue
		}
		if tag == "direct" {
			if up {
				s.directUp += bytes
			} else {
				s.directDown += bytes
			}
		} else {
			if up {
				s.proxyUp += bytes
			} else {
				s.proxyDown += bytes
			}
		}
	}
	t.rate = s
	t.total.proxyUp += s.proxyUp
	t.total.proxyDown += s.proxyDown
	t.total.directUp += s.directUp
	t.total.directDown += s.directDown
}

func attachLogs(config, path string) (string, error) {
	var c map[string]any
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return config, nil
	}
	log, _ := c["log"].(map[string]any)
	if log == nil {
		log = map[string]any{}
		c["log"] = log
	}
	log["error"] = path
	log["access"] = path
	out, err := json.Marshal(c)
	if err != nil {
		return config, nil
	}
	return string(out), nil
}

// validateVPNSafety refuses a VPN config that would let DNS leave the tunnel.
// Xray must capture port 53 from the TUN inbound and send it to a dns outbound.
// A config without that rule resolves through the host resolver instead.
func validateVPNSafety(config string) error {
	var c struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		DNS     json.RawMessage `json:"dns"`
		Routing struct {
			Rules []struct {
				InboundTag  []string        `json:"inboundTag"`
				Port        json.RawMessage `json:"port"`
				OutboundTag string          `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return fmt.Errorf("config is not valid JSON: %w", err)
	}
	tunTags := map[string]bool{}
	for _, in := range c.Inbounds {
		if in.Protocol == "tun" && in.Tag != "" {
			tunTags[in.Tag] = true
		}
	}
	if len(tunTags) == 0 {
		return errors.New("VPN config has no tagged tun inbound")
	}
	dnsOutbounds := map[string]bool{}
	for _, out := range c.Outbounds {
		if out.Protocol == "dns" && out.Tag != "" {
			dnsOutbounds[out.Tag] = true
		}
	}
	if len(c.DNS) == 0 || string(c.DNS) == "null" || len(dnsOutbounds) == 0 {
		return errors.New("VPN config has no dns module; refusing to start to avoid a DNS leak")
	}
	var dnsCfg struct {
		Servers []json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal(c.DNS, &dnsCfg); err != nil {
		return fmt.Errorf("VPN config has invalid dns module: %w", err)
	}
	for _, rawSrv := range dnsCfg.Servers {
		addr, port, tag, ok := parseDNSServerEntry(rawSrv)
		if !ok {
			continue
		}
		if isUnsafeLinuxVPNDNS(addr, port) {
			if tag == "local-dns" {
				return errors.New("Domain Fronting uses a hardcoded localhost DNS server that loops with Linux VPN DNS capture; use Proxy mode instead")
			}
			return errors.New("VPN mode on Linux cannot use localhost DNS because system DNS is routed into the tunnel; set an IP address for Local DNS in Settings or use Proxy mode")
		}
	}
	for _, rule := range c.Routing.Rules {
		if !portIs53(rule.Port) {
			continue
		}
		if len(rule.InboundTag) != 0 {
			applies := false
			for _, tag := range rule.InboundTag {
				if tunTags[tag] {
					applies = true
					break
				}
			}
			if !applies {
				continue
			}
		}
		if dnsOutbounds[rule.OutboundTag] {
			return nil
		}
		return fmt.Errorf("the first DNS rule for the tun inbound goes to %q, not a dns outbound; refusing to start to avoid a DNS leak", rule.OutboundTag)
	}
	return errors.New("VPN config has no DNS capture rule (port 53 to a dns outbound); refusing to start to avoid a DNS leak")
}

func parseDNSServerEntry(raw json.RawMessage) (addr string, port int, tag string, ok bool) {
	if err := json.Unmarshal(raw, &addr); err == nil {
		return addr, 0, "", true
	}
	var obj struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		Tag     string `json:"tag"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && obj.Address != "" {
		return obj.Address, obj.Port, obj.Tag, true
	}
	return "", 0, "", false
}

func isUnsafeLinuxVPNDNS(addr string, port int) bool {
	a := strings.TrimSpace(addr)
	if a == "" {
		return false
	}
	if i := strings.Index(a, "://"); i >= 0 {
		a = a[i+3:]
	}
	if i := strings.IndexByte(a, '/'); i >= 0 {
		a = a[:i]
	}
	if h, p, err := net.SplitHostPort(a); err == nil {
		a = h
		if port == 0 {
			if pn, perr := strconv.Atoi(p); perr == nil {
				port = pn
			}
		}
	}
	a = strings.Trim(a, "[]")
	lower := strings.ToLower(a)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(a); err == nil {
		if ip == netip.MustParseAddr("127.0.0.53") {
			return true
		}
		if ip.IsLoopback() && (port == 0 || port == 53) {
			return true
		}
	}
	return false
}

func portIs53(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "53" || s == `"53"` {
		return true
	}
	var n float64
	return json.Unmarshal(raw, &n) == nil && n == 53
}

// tunName reads the name of the config's TUN inbound. Xray checks that the fd
// it receives has the same name.
func tunName(config string) (string, error) {
	var c struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Name string `json:"name"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return "", fmt.Errorf("config is not valid JSON: %w", err)
	}
	for _, in := range c.Inbounds {
		if in.Protocol == "tun" {
			if in.Settings.Name == "" {
				return "xray0", nil
			}
			return in.Settings.Name, nil
		}
	}
	return "", errors.New("the config has no tun inbound")
}

// CloseScanner stops a running scan and waits for its events to drain.
func (m *manager) CloseScanner() {
	m.scanner.CloseScan()
}

func (m *manager) ScannerStart(config string) (string, error) {
	if strings.TrimSpace(config) == "" {
		return "", errors.New("scanner config is required")
	}
	if m.stateName() != stateDisconnected {
		m.Stop()
	}
	m.opMu.Lock()
	if m.scannerReserved || m.stateName() != stateDisconnected {
		m.opMu.Unlock()
		return "Could not start scanner: VPN is still active or a scan is already running", nil
	}
	m.scannerReserved = true
	m.opMu.Unlock()

	if err := m.initEnv(); err != nil {
		m.releaseScanner()
		return err.Error(), nil
	}
	if msg := m.scanner.StartScan(config); msg != "" {
		m.releaseScanner()
		return msg, nil
	}
	go m.pollScanner()
	return "", nil
}

func (m *manager) pollScanner() {
	defer m.releaseScanner()
	for {
		payload := m.scanner.PollEvent(500)
		if payload == "" {
			if !m.scanner.IsRunning() {
				return
			}
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			m.emit("scanner", map[string]any{"type": "error", "message": "invalid scanner event"})
			return
		}
		m.emit("scanner", event)
		switch event["type"] {
		case "done", "stopped", "error":
			return
		}
	}
}

func (m *manager) releaseScanner() {
	m.opMu.Lock()
	m.scannerReserved = false
	m.opMu.Unlock()
}

func (m *manager) ScannerControl(method string) string {
	var msg string
	switch method {
	case "scannerPause":
		msg = m.scanner.PauseScan()
	case "scannerResume":
		msg = m.scanner.ResumeScan()
	case "scannerStop":
		msg = m.scanner.StopScan()
	default:
		return "unknown scanner method"
	}
	return msg
}

func (m *manager) versions() map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return map[string]string{
		"xray":    xray.Version(),
		"psiphon": binaryVersion(ctx, psiphonBinary(m.assets), "-version"),
		"tor":     binaryVersion(ctx, torBinary(m.assets), "--version"),
	}
}

// startCurrentExit runs start for the attempt that still owns the session and
// installs the exit process it returns. Holding opMu across the shared config
// write and the spawn keeps an attempt that a start or stop superseded from
// overwriting the shared exit setup or leaving a process behind.
func (m *manager) startCurrentExit(a *attempt, start func() (*process, error)) (*process, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if !m.isCurrentLocked(a) {
		return nil, context.Canceled
	}
	p, err := start()
	if err != nil {
		return nil, err
	}
	a.exit = p
	return p, nil
}
