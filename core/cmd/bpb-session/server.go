package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"bpb/core/xray"
	"golang.org/x/sys/unix"
)

type config struct {
	Socket     string
	Assets     string
	Data       string
	ListenFD   int
	AppUID     int
	SharedData bool
}

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Args   json.RawMessage `json:"args"`
}

type server struct {
	cfg     config
	logs    *logs
	manager *manager
	helper  *helperClient

	listener *net.UnixListener
	conn     *net.UnixConn
	writeMu  sync.Mutex
	closeMu  sync.Mutex
	closed   bool
	fromFD   bool
	closedCh chan struct{}
}

func run(cfg config) error {
	if v := os.Getenv("BPB_LISTEN_FD"); v != "" {
		fd, err := strconv.Atoi(v)
		if err != nil || fd < 3 {
			return fmt.Errorf("invalid BPB_LISTEN_FD %q", v)
		}
		cfg.ListenFD = fd
	}
	if v := os.Getenv("BPB_APP_UID"); v != "" {
		uid, err := strconv.Atoi(v)
		if err != nil || uid <= 0 {
			return fmt.Errorf("invalid BPB_APP_UID %q", v)
		}
		cfg.AppUID = uid
	}
	cfg.SharedData = os.Getenv("BPB_SHARED_DATA") == "1"
	assets, err := assetsDir(cfg.Assets)
	if err != nil {
		return err
	}
	data := cfg.Data
	if data == "" {
		if data, err = dataDir(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	mode := os.FileMode(0o700)
	if cfg.SharedData {
		mode = 0o755
	}
	if err := os.Chmod(data, mode); err != nil {
		return fmt.Errorf("secure data directory: %w", err)
	}

	helper, err := openHelper()
	if err != nil {
		return err
	}
	s := &server{
		cfg:      config{Socket: cfg.Socket, Assets: assets, Data: data, ListenFD: cfg.ListenFD, AppUID: cfg.AppUID, SharedData: cfg.SharedData},
		logs:     newLogs(data),
		helper:   helper,
		closedCh: make(chan struct{}),
	}
	if s.cfg.AppUID == 0 {
		s.cfg.AppUID = os.Getuid()
	}
	s.manager = newManager(assets, data, helper, s.emit)
	if err := s.manager.initEnv(); err != nil {
		helper.Close()
		return err
	}
	if err := s.listen(); err != nil {
		helper.Close()
		return err
	}
	defer s.close()

	conn, err := s.accept()
	if err != nil {
		return err
	}
	s.conn = conn
	// The app subscribes to state events when it connects; send the current
	// state first, like Android's EventChannel does on listen.
	s.emit("state", s.manager.currentState())
	// One private client: unlink the path now, so nothing else can connect.
	_ = os.Remove(cfg.Socket)
	_ = s.listener.Close()

	if helper != nil {
		go func() {
			<-helper.done
			s.shutdown()
		}()
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)
	go func() {
		select {
		case <-signals:
			s.shutdown()
		case <-s.closedCh:
		}
	}()

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 64<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			s.respond(json.RawMessage("null"), nil, fmt.Errorf("invalid request: %w", err))
			continue
		}
		go s.handle(req)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, syscall.ECONNRESET) {
		if strings.Contains(err.Error(), "token too long") {
			return err
		}
	}
	return nil
}

func (s *server) listen() error {
	if s.cfg.ListenFD > 0 {
		f := os.NewFile(uintptr(s.cfg.ListenFD), "bpb-listen")
		if f == nil {
			return errors.New("the BPB listener descriptor is not available")
		}
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("listener descriptor: %w", err)
		}
		unixLn, ok := ln.(*net.UnixListener)
		if !ok {
			_ = ln.Close()
			return errors.New("the BPB listener is not a Unix socket")
		}
		unixLn.SetUnlinkOnClose(false)
		s.listener = unixLn
		s.fromFD = true
		return nil
	}
	if fi, err := os.Lstat(s.cfg.Socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket", s.cfg.Socket)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
			return fmt.Errorf("%s belongs to another user", s.cfg.Socket)
		}
		if err := os.Remove(s.cfg.Socket); err != nil {
			return err
		}
	}
	addr := &net.UnixAddr{Name: s.cfg.Socket, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.cfg.Socket, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(s.cfg.Socket, 0o600); err != nil {
		ln.Close()
		return err
	}
	s.listener = ln
	return nil
}

func (s *server) accept() (*net.UnixConn, error) {
	_ = s.listener.SetDeadline(time.Now().Add(60 * time.Second))
	conn, err := s.listener.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("accept: %w", err)
	}
	uid, err := peerUID(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if uid != s.cfg.AppUID {
		conn.Close()
		return nil, fmt.Errorf("refused a connection from uid %d", uid)
	}
	return conn, nil
}

func peerUID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
	}
	var uid int
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = int(cred.Uid)
	}); err != nil {
		return -1, err
	}
	return uid, credErr
}

func (s *server) shutdown() {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return
	}
	s.closed = true
	close(s.closedCh)
	s.closeMu.Unlock()

	if s.conn != nil {
		_ = s.conn.Close()
	}
	if s.manager != nil {
		s.manager.Stop()
		s.manager.CloseScanner()
		s.manager.StopSetupTor()
	}
	s.helper.Close()
}

func (s *server) close() {
	s.shutdown()
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.cfg.Socket != "" && !s.fromFD {
		_ = os.Remove(s.cfg.Socket)
	}
}

func (s *server) emit(event string, data any) {
	s.write(map[string]any{"event": event, "data": data})
}

func (s *server) respond(id json.RawMessage, result any, err error) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	var out map[string]any
	if err != nil {
		out = map[string]any{"id": id, "error": err.Error()}
	} else {
		out = map[string]any{"id": id, "result": result}
	}
	s.write(out)
}

func (s *server) write(v any) {
	line, err := json.Marshal(v)
	if err != nil {
		return
	}
	line = append(line, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.conn == nil {
		return
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = s.conn.Write(line)
}

func (s *server) handle(req request) {
	defer func() {
		if r := recover(); r != nil {
			s.respond(req.ID, nil, fmt.Errorf("internal error: %v", r))
		}
	}()
	result, err := s.dispatch(req.Method, req.Args)
	s.respond(req.ID, result, err)
}

func (s *server) dispatch(method string, raw json.RawMessage) (any, error) {
	switch method {
	case "prepare":
		return true, nil
	case "supportsAppendHttpProxy":
		return false, nil
	case "start":
		var args startArgs
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		return nil, s.manager.Start(args.options())
	case "stop":
		s.manager.Stop()
		return nil, nil
	case "state":
		return s.manager.currentState(), nil
	case "readLog":
		var args struct {
			Log string `json:"log"`
		}
		_ = decodeArgs(raw, &args)
		if args.Log == "" {
			args.Log = logXray
		}
		return s.manager.logs.tail(args.Log, 64*1024), nil
	case "logSizes":
		return s.manager.logs.sizes(), nil
	case "clearLog":
		s.manager.logs.clear()
		return nil, nil
	case "versions":
		return s.manager.versions(), nil
	case "saveGeoAssets":
		return nil, s.saveGeoAssets(raw)
	case "appInfo":
		return map[string]any{"version": "", "abis": []string{runtime.GOARCH}}, nil
	case "measureDelay":
		if !s.manager.controller.IsRunning() {
			return nil, errors.New("Not connected")
		}
		return s.manager.controller.MeasureDelay(defaultTestURL)
	case "getMyIp":
		var args struct {
			URL string `json:"url"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		if args.URL == "" {
			return nil, errors.New("url is required")
		}
		if !s.manager.controller.IsRunning() {
			return nil, errors.New("Not connected")
		}
		ip, err := s.manager.controller.GetMyIp(args.URL)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ip":                ip.IP,
			"country_code":      ip.CountryCode,
			"organization_name": ip.ISP,
		}, nil
	case "sshHostKey":
		return s.manager.controller.SSHHostKey(), nil
	case "scannerStart":
		var args struct {
			Config string `json:"config"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		return s.manager.ScannerStart(args.Config)
	case "scannerPause", "scannerResume", "scannerStop":
		return s.manager.ScannerControl(method), nil
	case "trafficStats":
		return s.manager.trafficStats(), nil
	case "mitmCaExists":
		return mitmExists(s.manager.data), nil
	case "saveMitmCa":
		var args struct {
			Cert string `json:"cert"`
			Key  string `json:"key"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		return nil, saveMitm(s.manager.data, args.Cert, args.Key)
	case "installMitmCa":
		path := filepath.Join(s.manager.data, mitmCert)
		if _, err := os.Stat(path); err != nil {
			return nil, errors.New("the MITM certificate has not been created yet")
		}
		return path, nil
	case "startSetupTor":
		var args struct {
			Bridges []string `json:"bridges"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		return s.manager.StartSetupTor(args.Bridges)
	case "setupTorStatus":
		return s.manager.SetupTorStatus(), nil
	case "stopSetupTor":
		s.manager.StopSetupTor()
		return nil, nil
	case "startEchGateway":
		if err := xray.StartEchGateway(); err != "" {
			return nil, errors.New(err)
		}
		return nil, nil
	case "checkDns":
		var args struct {
			Request string `json:"request"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		if strings.TrimSpace(args.Request) == "" {
			return nil, errors.New("DNS test request is required")
		}
		return xray.CheckDNSJSON(args.Request), nil
	default:
		return nil, fmt.Errorf("unknown method %q", method)
	}
}

type startArgs struct {
	Config          string   `json:"config"`
	Remark          string   `json:"remark"`
	PerAppMode      string   `json:"perAppMode"`
	Apps            []string `json:"apps"`
	MTU             int      `json:"mtu"`
	AppendHTTPProxy bool     `json:"appendHttpProxy"`
	ProxyOnly       bool     `json:"proxyOnly"`
	Exit            string   `json:"exit"`
	ExitDirect      bool     `json:"exitDirect"`
	ExitRegion      string   `json:"exitRegion"`
	TorBridge       string   `json:"torBridge"`
	TorCustom       []string `json:"torCustomBridges"`
	PsiphonConfig   string   `json:"psiphonConfig"`
	SSHConfig       string   `json:"sshConfig"`
	BrowserDialer   bool     `json:"browserDialer"`
	Verify          bool     `json:"verifyConnection"`
}

func (a startArgs) options() startOptions {
	return startOptions{
		Config: a.Config, Remark: a.Remark, PerAppMode: a.PerAppMode, Apps: a.Apps,
		MTU: a.MTU, AppendHTTPProxy: a.AppendHTTPProxy, ProxyOnly: a.ProxyOnly,
		Exit: a.Exit, ExitDirect: a.ExitDirect, ExitRegion: a.ExitRegion,
		TorBridge: a.TorBridge, TorCustom: a.TorCustom, PsiphonConfig: a.PsiphonConfig,
		SSHConfig: a.SSHConfig, BrowserDialer: a.BrowserDialer, Verify: a.Verify,
	}
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

const (
	mitmCert = "bpb-cert.crt"
	mitmKey  = "bpb-cert.key"
)

func mitmExists(data string) bool {
	for _, name := range []string{mitmCert, mitmKey} {
		if fi, err := os.Stat(filepath.Join(data, name)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func saveMitm(data, cert, key string) error {
	if cert == "" || key == "" {
		return errors.New("cert and key are required")
	}
	if err := os.WriteFile(filepath.Join(data, mitmKey), []byte(key), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(data, mitmCert), []byte(cert), 0o644)
}

func (s *server) saveGeoAssets(raw json.RawMessage) error {
	var args struct {
		Files map[string]struct {
			Data   string `json:"data"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return err
	}
	files := make(map[string]assetFile, len(args.Files))
	for name, file := range args.Files {
		if name != "geoip.dat" && name != "geosite.dat" {
			return fmt.Errorf("unknown geo file %q", name)
		}
		data, err := base64.StdEncoding.DecodeString(file.Data)
		if err != nil {
			return fmt.Errorf("%s: invalid base64 data", name)
		}
		files[name] = assetFile{Data: data, SHA256: file.SHA256}
	}
	return saveGeoAssets(s.manager.data, files)
}
