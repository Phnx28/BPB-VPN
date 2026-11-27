package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	setupTorHTTPPort    = 10840
	setupTorControlPort = 10841
)

type torSetup struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	process  *process
	progress int
	running  bool
	errText  string
}

// StartSetupTor starts the setup wizard's Tor: an HTTP CONNECT proxy on
// 127.0.0.1:10840, outside any VPN. The port is returned immediately; progress
// is polled with SetupTorStatus.
func (m *manager) StartSetupTor(bridges []string) (int, error) {
	if len(bridges) == 0 {
		return 0, errors.New("No bridges")
	}
	binary := torBinary(m.assets)
	if binary == "" {
		return 0, errors.New("Tor is not installed: add tor and lyrebird to the BPB bundle")
	}
	lyrebird := lyrebirdBinary(m.assets)
	if lyrebird == "" {
		return 0, errors.New("lyrebird is not installed: add it to the BPB bundle")
	}
	bridgeLines, err := bridgesToLines(bridges)
	if err != nil {
		return 0, err
	}

	dir := filepath.Join(m.data, "tor-setup")
	dataDir := filepath.Join(dir, "data")
	logPath := filepath.Join(dir, "tor.log")
	if err := validateTorPaths(dataDir, logPath, lyrebird); err != nil {
		return 0, err
	}

	m.setupOpMu.Lock()
	defer m.setupOpMu.Unlock()

	m.setupMu.Lock()
	old := m.setupTor
	m.setupTor = nil
	m.setupMu.Unlock()
	if old != nil {
		old.stop()
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return 0, err
	}
	cookie := filepath.Join(dataDir, "control_auth_cookie")
	_ = os.Remove(cookie)
	torrc := filepath.Join(dir, "torrc")
	conf := renderSetupTorrc(dataDir, logPath, lyrebird, bridgeLines)
	if err := os.WriteFile(torrc, []byte(conf), 0o600); err != nil {
		return 0, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &torSetup{cancel: cancel, running: true}
	m.setupMu.Lock()
	m.setupTor = s
	m.setupMu.Unlock()

	box := &errorBox{}
	sink := &lineWriter{line: func(line string) {
		if _, after, ok := strings.Cut(line, "[err]"); ok {
			box.set(strings.TrimSpace(after))
		}
	}}
	cmd := exec.Command(binary, "-f", torrc)
	cmd.Dir = dir
	cmd.Stdout = sink
	cmd.Stderr = sink
	p, err := startProcess(cmd, nil, func(msg string) {
		s.mu.Lock()
		s.running = false
		if s.errText == "" {
			if e := box.get(); e != "" {
				s.errText = e
			} else {
				s.errText = "Tor " + msg
			}
		}
		s.mu.Unlock()
		cancel()
	})
	if err != nil {
		s.mu.Lock()
		s.running = false
		s.errText = err.Error()
		s.mu.Unlock()
		cancel()
		return 0, err
	}
	s.mu.Lock()
	s.process = p
	s.mu.Unlock()

	failure := make(chan error, 1)
	go func() {
		followTorControl(ctx, p.done, cookie, setupTorControlPort, func(progress int) {
			s.mu.Lock()
			if progress > s.progress {
				s.progress = progress
			}
			s.mu.Unlock()
		}, func(string) {}, func() {
			s.mu.Lock()
			s.progress = 100
			s.mu.Unlock()
		}, failure)
		close(failure)
	}()
	go func() {
		err, ok := <-failure
		if !ok || err == nil {
			return
		}
		s.mu.Lock()
		s.running = false
		if s.errText == "" {
			// A Tor [err] line is the real reason; the control-port failure is
			// only a symptom of the process going away.
			if e := box.get(); e != "" {
				s.errText = e
			} else {
				s.errText = err.Error()
			}
		}
		s.mu.Unlock()
		cancel()
		p.stop()
	}()
	return setupTorHTTPPort, nil
}

func renderSetupTorrc(dataDir, logPath, lyrebird, bridgeLines string) string {
	return strings.Join([]string{
		"DataDirectory " + torQuote(dataDir),
		"SocksPort 0",
		"HTTPTunnelPort 127.0.0.1:" + strconv.Itoa(setupTorHTTPPort),
		"ControlPort 127.0.0.1:" + strconv.Itoa(setupTorControlPort),
		"CookieAuthentication 1",
		"Log notice file " + torQuote(logPath),
		"ClientOnly 1",
		"AvoidDiskWrites 1",
		"__OwningControllerProcess " + strconv.Itoa(os.Getpid()),
		"UseBridges 1",
		"ClientTransportPlugin meek_lite,obfs4,webtunnel exec " + torQuote(lyrebird),
		"ClientTransportPlugin snowflake exec " + torQuote(lyrebird),
	}, "\n") + "\n" + bridgeLines
}

func (s *torSetup) stop() {
	s.mu.Lock()
	p := s.process
	cancel := s.cancel
	s.process = nil
	s.running = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if p != nil {
		p.stop()
	}
}

func bridgesToLines(bridges []string) (string, error) {
	var b strings.Builder
	for _, bridge := range bridges {
		trimmed := strings.TrimSpace(bridge)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, "\r\n\x00") {
			return "", errors.New("invalid bridge line")
		}
		b.WriteString("Bridge ")
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return "", errors.New("No bridges")
	}
	return b.String(), nil
}

func (m *manager) SetupTorStatus() map[string]any {
	m.setupMu.Lock()
	s := m.setupTor
	m.setupMu.Unlock()
	status := map[string]any{"progress": 0, "running": false, "error": nil}
	if s == nil {
		return status
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	status["progress"] = s.progress
	status["running"] = s.running
	if s.errText != "" {
		status["error"] = s.errText
	}
	return status
}

func (m *manager) StopSetupTor() {
	m.setupOpMu.Lock()
	defer m.setupOpMu.Unlock()
	m.setupMu.Lock()
	s := m.setupTor
	m.setupTor = nil
	m.setupMu.Unlock()
	if s != nil {
		s.stop()
	}
}
