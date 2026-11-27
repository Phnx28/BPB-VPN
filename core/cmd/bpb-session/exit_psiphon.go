package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

func (m *manager) startPsiphon(a *attempt, o startOptions) error {
	binary := psiphonBinary(m.assets)
	if binary == "" {
		return errors.New("Psiphon is not installed: add bpb-psiphon to the BPB bundle")
	}
	dir := filepath.Join(m.data, "psiphon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := m.psiphonConfig(o, dir)
	if err != nil {
		return err
	}
	configFile := filepath.Join(dir, "config.json")

	m.logs.append(logPsiphon, "starting, region "+orFastest(o.ExitRegion))
	m.setDetail(a, "Psiphon · Finding a server…")

	ready := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(ready) }) }
	last := &errorBox{}
	var state struct {
		sync.Mutex
		failed    int
		connected bool
		lost      bool
	}
	sink := &lineWriter{line: func(line string) {
		if strings.TrimSpace(line) == "" {
			return
		}
		m.logs.appendRaw(logPsiphon, line)
		switch {
		case strings.HasPrefix(line, `{"event"`):
			var event struct {
				Event   string `json:"event"`
				Message string `json:"message"`
			}
			if json.Unmarshal([]byte(line), &event) != nil {
				return
			}
			switch event.Event {
			case "ready":
				state.Lock()
				state.connected = true
				state.Unlock()
				markReady()
			case "error":
				last.set(event.Message)
			}
		case strings.Contains(line, `"message":"failed to connect to `):
			state.Lock()
			state.failed++
			failed, connected := state.failed, state.connected
			state.Unlock()
			if !connected {
				if failed == 1 {
					m.setDetail(a, "Psiphon · 1 server failed")
				} else {
					m.setDetail(a, fmt.Sprintf("Psiphon · %d servers failed", failed))
				}
			}
		case strings.Contains(line, `"noticeType":"Tunnels"`):
			var notice struct {
				Data struct {
					Count int `json:"count"`
				} `json:"data"`
			}
			if json.Unmarshal([]byte(line), &notice) != nil {
				return
			}
			var detail string
			state.Lock()
			switch {
			case notice.Data.Count == 0 && state.connected && !state.lost:
				state.lost = true
				detail = "reconnecting"
			case notice.Data.Count > 0 && state.lost:
				state.lost = false
				detail = "reconnected"
			}
			state.Unlock()
			switch detail {
			case "reconnecting":
				m.setDetail(a, "Psiphon · Reconnecting…")
			case "reconnected":
				m.setDetail(a, "")
			}
		}
	}}

	cmd := exec.Command(binary, "-config", configFile)
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = sink
	cmd.Stderr = sink
	p, err := m.startCurrentExit(a, func() (*process, error) {
		if err := os.WriteFile(configFile, raw, 0o600); err != nil {
			return nil, err
		}
		p, err := startProcess(cmd, stdin, func(msg string) {
			m.fail(a, fmt.Errorf("Psiphon %s", msg))
		})
		if err != nil {
			return nil, fmt.Errorf("start Psiphon: %w", err)
		}
		return p, nil
	})
	if err != nil {
		_ = stdin.Close()
		return err
	}

	select {
	case <-a.ctx.Done():
		p.stop()
		return a.ctx.Err()
	case <-ready:
		if a.ctx.Err() != nil {
			p.stop()
			return a.ctx.Err()
		}
		m.logs.append(logPsiphon, "connected")
		return nil
	case <-p.done:
		msg := last.get()
		if msg == "" {
			msg = "could not connect"
		}
		return errors.New("Psiphon: " + msg)
	}
}

func (m *manager) psiphonConfig(o startOptions, dataDir string) ([]byte, error) {
	raw, err := readJSONFile(filepath.Join(m.assets, "psiphon_config.json"))
	if err != nil {
		return nil, err
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, err
	}
	config["DataRootDirectory"] = dataDir
	config["EgressRegion"] = o.ExitRegion
	if !o.ExitDirect {
		config["UpstreamProxyURL"] = "socks5://127.0.0.1:" + fmt.Sprint(exitUpstreamPort)
	}
	config["BpbSocksListen"] = fmt.Sprintf("127.0.0.1:%d", exitSocksPort)
	config["BpbDnsListen"] = fmt.Sprintf("127.0.0.1:%d", exitDNSPort)
	if strings.TrimSpace(o.PsiphonConfig) != "" {
		var extra map[string]any
		if err := json.Unmarshal([]byte(o.PsiphonConfig), &extra); err != nil {
			return nil, fmt.Errorf("Psiphon extra settings: %w", err)
		}
		for key, value := range extra {
			config[key] = value
		}
	}
	return json.Marshal(config)
}
