// Package probe drives a real bpb-session binary through its private NDJSON
// socket and through the SOCKS listener that its start method opens. It uses
// only the standard library so the same code runs on the host and inside a
// disposable container.
package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options select the binary, its runtime assets and a writable work directory.
type Options struct {
	Session string
	Assets  string
	Work    string
	// Methods are request names the desktop bridge can send. Run calls each one
	// and records the ones the session does not know, so the two sides cannot
	// drift apart silently.
	Methods []string
}

// Result is the evidence the probe collected. A zero Result means the probe
// did not run.
type Result struct {
	InitialState      string `json:"initialState"`
	VPNModeDenied     bool   `json:"vpnModeDenied"`
	ConnectedState    string `json:"connectedState"`
	TCPEcho           bool   `json:"tcpEcho"`
	UDPEcho           bool   `json:"udpEcho"`
	TCPBytes          int    `json:"tcpBytes"`
	UDPBytes          int    `json:"udpBytes"`
	ExitCode          int    `json:"exitCode"`
	UnixSocketRemoved bool   `json:"unixSocketRemoved"`
	TCPListenerClosed bool   `json:"tcpListenerClosed"`
	SessionLog        string `json:"sessionLog,omitempty"`
	MethodsCalled     int      `json:"methodsCalled"`
	UnknownMethods    []string `json:"unknownMethods,omitempty"`
}

const tunOnlyConfig = `{"inbounds":[{"protocol":"tun","settings":{"name":"xray0"}}],"outbounds":[{"protocol":"freedom"}]}`

// Run starts the session, proves that it refuses VPN mode without bpb-net,
// starts proxy mode, sends one TCP and one UDP payload through SOCKS to echo
// servers, then closes the client side and checks that the process and its
// listeners are gone.
func Run(ctx context.Context, o Options) (*Result, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("probe must run as an unprivileged user")
	}
	if o.Work == "" {
		return nil, errors.New("work directory is required")
	}
	if err := checkBinary(o.Session); err != nil {
		return nil, err
	}
	if err := checkAssets(o.Assets); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Work, 0o700); err != nil {
		return nil, fmt.Errorf("create work directory: %w", err)
	}
	data := filepath.Join(o.Work, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	socket := filepath.Join(o.Work, "session.sock")
	_ = os.Remove(socket)

	tcpLn, tcpAddr, err := startTCPEcho()
	if err != nil {
		return nil, fmt.Errorf("TCP echo server: %w", err)
	}
	defer tcpLn.Close()
	udpConn, udpAddr, err := startUDPEcho()
	if err != nil {
		return nil, fmt.Errorf("UDP echo server: %w", err)
	}
	defer udpConn.Close()

	logs := &syncBuffer{}
	cmd := exec.Command(o.Session, "--socket", socket, "--assets", o.Assets, "--data", data)
	cmd.Dir = o.Work
	cmd.Stdout = logs
	cmd.Stderr = logs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start bpb-session: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	finished := false
	defer func() {
		if !finished && cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}()

	conn, err := waitForSocket(ctx, socket, exited, logs)
	if err != nil {
		return nil, err
	}
	s := newSession(conn)
	defer s.Close()

	res := &Result{}
	initial, err := s.WaitState(10*time.Second, "")
	if err != nil {
		return nil, fmt.Errorf("initial state: %w", err)
	}
	res.InitialState = initial.State

	// The socket peer is not a bpb-net parent, so VPN mode must be refused.
	_, err = s.Call("start", map[string]any{"config": tunOnlyConfig, "proxyOnly": false}, 10*time.Second)
	var rpc *RPCError
	if !errors.As(err, &rpc) || !strings.Contains(rpc.Message, "bpb-net") {
		return nil, fmt.Errorf("VPN mode without bpb-net was not refused as expected: %v", err)
	}
	res.VPNModeDenied = true

	// Every request the desktop bridge can send must be known to the session.
	// Any answer counts, including an argument error; "unknown method" is drift.
	for _, method := range o.Methods {
		if method == "" {
			continue
		}
		res.MethodsCalled++
		_, err := s.Call(method, map[string]any{}, 15*time.Second)
		if err != nil && strings.Contains(err.Error(), "unknown method") {
			res.UnknownMethods = append(res.UnknownMethods, method)
		}
	}

	port, err := freePort()
	if err != nil {
		return nil, err
	}
	config, err := proxyConfig(port)
	if err != nil {
		return nil, err
	}
	if _, err := s.Call("start", map[string]any{
		"config": config, "proxyOnly": true, "remark": "integration/linux",
	}, 20*time.Second); err != nil {
		return nil, fmt.Errorf("start proxy mode: %w", err)
	}
	connected, err := s.WaitState(45*time.Second, "connected")
	if err != nil {
		return nil, fmt.Errorf("wait for connected: %w (log: %s)", err, tail(logs.String()))
	}
	res.ConnectedState = connected.State
	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	tcpPayload := []byte("bpb-tcp-" + token())
	got, err := SocksTCP(socksAddr, tcpAddr, tcpPayload)
	if err != nil {
		return nil, fmt.Errorf("TCP through SOCKS: %w", err)
	}
	if !bytes.Equal(got, tcpPayload) {
		return nil, fmt.Errorf("TCP through SOCKS returned %q, want %q", got, tcpPayload)
	}
	res.TCPEcho = true
	res.TCPBytes = len(got)

	udpPayload := []byte("bpb-udp-" + token())
	got, err = SocksUDP(socksAddr, udpAddr, udpPayload)
	if err != nil {
		return nil, fmt.Errorf("UDP through SOCKS: %w", err)
	}
	if !bytes.Equal(got, udpPayload) {
		return nil, fmt.Errorf("UDP through SOCKS returned %q, want %q", got, udpPayload)
	}
	res.UDPEcho = true
	res.UDPBytes = len(got)

	stateRaw, err := s.Call("state", nil, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	var state statePayload
	if err := json.Unmarshal(stateRaw, &state); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	if state.State != "connected" {
		return nil, fmt.Errorf("state is %q while the tunnel is in use", state.State)
	}

	// The app's exit path is client EOF. Do not send stop first.
	s.Close()
	select {
	case err := <-exited:
		finished = true
		res.ExitCode = cmd.ProcessState.ExitCode()
		if err != nil {
			return nil, fmt.Errorf("bpb-session exited with an error after client EOF: %w (log: %s)", err, tail(logs.String()))
		}
	case <-time.After(10 * time.Second):
		return nil, fmt.Errorf("bpb-session did not exit within 10s after client EOF (log: %s)", tail(logs.String()))
	}
	res.SessionLog = tail(logs.String())

	res.UnixSocketRemoved = waitUnixGone(socket, 2*time.Second)
	if !res.UnixSocketRemoved {
		return nil, fmt.Errorf("the Unix socket %s still exists after the session exited", socket)
	}
	res.TCPListenerClosed = waitTCPClosed(socksAddr, 2*time.Second)
	if !res.TCPListenerClosed {
		return nil, fmt.Errorf("the SOCKS listener %s still accepts connections after the session exited", socksAddr)
	}
	udpProbe, err := net.DialTimeout("udp4", socksAddr, time.Second)
	if err != nil {
		return nil, fmt.Errorf("UDP cleanup probe: %w", err)
	}
	_ = udpProbe.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = udpProbe.Write([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	buf := make([]byte, 16)
	if _, err := udpProbe.Read(buf); err == nil {
		_ = udpProbe.Close()
		return nil, errors.New("the SOCKS UDP relay still answers after the session exited")
	}
	_ = udpProbe.Close()

	return res, nil
}

func checkBinary(path string) error {
	if path == "" {
		return errors.New("session binary path is empty")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("session binary: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable regular file", path)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("%s has a setuid or setgid bit", path)
	}
	return nil
}

func checkAssets(dir string) error {
	if dir == "" {
		return errors.New("assets directory is empty")
	}
	for _, name := range []string{"geoip.dat", "geosite.dat", "tor_geoip", "tor_geoip6"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("runtime asset %s: %w", name, err)
		}
		if !fi.Mode().IsRegular() || fi.Size() == 0 {
			return fmt.Errorf("runtime asset %s is not a non-empty regular file", name)
		}
	}
	return nil
}

func waitForSocket(ctx context.Context, path string, exited <-chan error, logs *syncBuffer) (net.Conn, error) {
	deadline := time.Now().Add(20 * time.Second)
	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("bpb-session did not open %s within 20s (log: %s)", path, tail(logs.String()))
		}
		select {
		case err := <-exited:
			return nil, fmt.Errorf("bpb-session exited before opening its socket: %v (log: %s)", err, tail(logs.String()))
		default:
		}
		if _, err := os.Stat(path); err == nil {
			conn, err := net.DialTimeout("unix", path, 500*time.Millisecond)
			if err == nil {
				return conn, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func startTCPEcho() (net.Listener, string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln, ln.Addr().String(), nil
}

func startUDPEcho() (net.PacketConn, string, error) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := pc.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()
	return pc, pc.LocalAddr().String(), nil
}

func freePort() (int, error) {
	for range 20 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = ln.Close()
		if err != nil {
			if pc != nil {
				_ = pc.Close()
			}
			continue
		}
		_ = pc.Close()
		return port, nil
	}
	return 0, errors.New("could not reserve a port for TCP and UDP")
}

func proxyConfig(port int) (string, error) {
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag": "socks-in", "listen": "127.0.0.1", "port": port,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true},
		}},
		"outbounds": []any{map[string]any{
			"tag": "proxy", "protocol": "freedom", "settings": map[string]any{},
		}},
		"stats": map[string]any{},
		"policy": map[string]any{"system": map[string]any{
			"statsInboundUplink": true, "statsInboundDownlink": true,
			"statsOutboundUplink": true, "statsOutboundDownlink": true,
		}},
	}
	b, err := json.Marshal(cfg)
	return string(b), err
}

// SocksTCP sends payload to target through a SOCKS5 CONNECT on proxy and
// returns the echoed bytes.
func SocksTCP(proxy, target string, payload []byte) ([]byte, error) {
	ip, port, err := splitIPv4(target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp4", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return nil, fmt.Errorf("SOCKS greeting reply %v", reply)
	}
	req := []byte{5, 1, 0, 1}
	req = append(req, ip[:]...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	if _, _, err := readSocksReply(conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return nil, err
	}
	return got, nil
}

// SocksUDP sends one datagram to target through a SOCKS5 UDP ASSOCIATE on
// proxy and returns the echoed payload.
func SocksUDP(proxy, target string, payload []byte) ([]byte, error) {
	ip, port, err := splitIPv4(target)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp4", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return nil, fmt.Errorf("SOCKS greeting reply %v", reply)
	}
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	bind, bindPort, err := readSocksReply(conn)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(proxy)
	if err != nil {
		return nil, err
	}
	if bind == "0.0.0.0" || bind == "::" {
		bind = host
	}
	udp, err := net.DialTimeout("udp4", net.JoinHostPort(bind, strconv.Itoa(bindPort)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(15 * time.Second))
	packet := []byte{0, 0, 0, 1}
	packet = append(packet, ip[:]...)
	packet = binary.BigEndian.AppendUint16(packet, port)
	packet = append(packet, payload...)
	if _, err := udp.Write(packet); err != nil {
		return nil, err
	}
	buf := make([]byte, 64*1024)
	n, err := udp.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseUDPReply(buf[:n])
}

func splitIPv4(addr string) ([4]byte, uint16, error) {
	var out [4]byte
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return out, 0, err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return out, 0, fmt.Errorf("%s is not an IPv4 address", host)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return out, 0, fmt.Errorf("%s: %w", portText, err)
	}
	copy(out[:], ip)
	return out, uint16(port), nil
}

func readSocksReply(r io.Reader) (string, int, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", 0, err
	}
	if head[0] != 5 {
		return "", 0, fmt.Errorf("SOCKS version %d", head[0])
	}
	if head[1] != 0 {
		return "", 0, fmt.Errorf("SOCKS reply code %d", head[1])
	}
	var host string
	switch head[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	default:
		return "", 0, fmt.Errorf("SOCKS address type %d", head[3])
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(p)), nil
}

func parseUDPReply(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errors.New("short SOCKS UDP reply")
	}
	if b[0] != 0 || b[1] != 0 {
		return nil, fmt.Errorf("SOCKS UDP reserved bytes %v", b[:2])
	}
	if b[2] != 0 {
		return nil, fmt.Errorf("fragmented SOCKS UDP reply %d", b[2])
	}
	off := 4
	switch b[3] {
	case 1:
		off += 4
	case 3:
		if len(b) < 5 {
			return nil, errors.New("short SOCKS UDP domain reply")
		}
		off += 1 + int(b[4])
	case 4:
		off += 16
	default:
		return nil, fmt.Errorf("SOCKS UDP address type %d", b[3])
	}
	off += 2
	if off > len(b) {
		return nil, errors.New("truncated SOCKS UDP reply")
	}
	return b[off:], nil
}

type statePayload struct {
	State       string  `json:"state"`
	Error       *string `json:"error"`
	ConnectedAt int64   `json:"connectedAt"`
	Detail      *string `json:"detail"`
}

// RPCError is an error answer from bpb-session, not a transport failure.
type RPCError struct{ Message string }

func (e *RPCError) Error() string { return e.Message }

type message struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *string         `json:"error"`
	Event  string          `json:"event"`
	Data   json.RawMessage `json:"data"`
}

type session struct {
	conn      net.Conn
	reader    *bufio.Reader
	msgs      chan message
	events    []message
	next      int
	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

func newSession(conn net.Conn) *session {
	s := &session{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 64*1024),
		msgs:   make(chan message, 256),
		done:   make(chan struct{}),
	}
	go s.read()
	return s
}

func (s *session) read() {
	defer close(s.msgs)
	for {
		line, err := s.reader.ReadBytes('\n')
		if len(line) > 0 {
			var m message
			if json.Unmarshal(line, &m) == nil {
				select {
				case s.msgs <- m:
				case <-s.done:
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *session) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close()
	})
}

func (s *session) Call(method string, args any, timeout time.Duration) (json.RawMessage, error) {
	s.writeMu.Lock()
	s.next++
	id := strconv.Itoa(s.next)
	req := map[string]any{"id": id, "method": method}
	if args != nil {
		req["args"] = args
	}
	line, err := json.Marshal(req)
	if err != nil {
		s.writeMu.Unlock()
		return nil, err
	}
	line = append(line, '\n')
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = s.conn.Write(line)
	s.writeMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("write %s: %w", method, err)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-s.msgs:
			if !ok {
				return nil, fmt.Errorf("bpb-session closed before answering %s", method)
			}
			if m.Event != "" {
				s.events = append(s.events, m)
				continue
			}
			if string(m.ID) == `"`+id+`"` {
				if m.Error != nil {
					return nil, &RPCError{Message: *m.Error}
				}
				return m.Result, nil
			}
		case <-timer.C:
			return nil, fmt.Errorf("no answer to %s within %s", method, timeout)
		}
	}
}

func (s *session) WaitState(timeout time.Duration, want string) (statePayload, error) {
	for _, m := range s.events {
		if m.Event != "state" {
			continue
		}
		var st statePayload
		if err := json.Unmarshal(m.Data, &st); err != nil {
			return st, err
		}
		if st.Error != nil && *st.Error != "" {
			return st, fmt.Errorf("state error: %s", *st.Error)
		}
		if want == "" || st.State == want {
			return st, nil
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-s.msgs:
			if !ok {
				return statePayload{}, errors.New("bpb-session closed while waiting for a state")
			}
			s.events = append(s.events, m)
			if m.Event != "state" {
				continue
			}
			var st statePayload
			if err := json.Unmarshal(m.Data, &st); err != nil {
				return st, err
			}
			if st.Error != nil && *st.Error != "" {
				return st, fmt.Errorf("state error: %s", *st.Error)
			}
			if want == "" || st.State == want {
				return st, nil
			}
		case <-timer.C:
			return statePayload{}, fmt.Errorf("no state %q within %s", want, timeout)
		}
	}
}

func waitUnixGone(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return true
		}
		if c, err := net.DialTimeout("unix", path, 200*time.Millisecond); err != nil {
			return true
		} else {
			_ = c.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func waitTCPClosed(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		_ = c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func token() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func tail(s string) string {
	const max = 2000
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
