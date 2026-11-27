// Package supervisor is the privileged half of BPB on Linux.
//
// pkexec starts bpb-net as root. It creates the app's socket, starts the fixed
// bpb-session binary as a dedicated unprivileged user over a socketpair, and
// answers that child's requests: create a TUN device, set policy routing, and
// pass the descriptor back. The session, Xray, Tor and Psiphon stay
// unprivileged. A uid policy rule sends the session's outbound traffic to the
// main table before the tunnel rule, so Xray never loops into its own tun.
//
// When the session exits or the helper is told to stop, everything the helper
// added is rolled back. A process lock plus a marked nftables table make a
// crash recoverable on the next start.
package supervisor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bpb/linux/network/netcfg"
	"golang.org/x/sys/unix"
)

const (
	// sessionBinary is the only executable the helper will start. It must be
	// root-owned and not writable by group or others.
	sessionBinary = "/usr/lib/bpb/bpb-session"
	// lockPath is the only lock file the helper will use. It must be in a
	// root-owned directory and owned by the helper's effective user.
	lockPath = "/run/bpb-net.lock"
	// sessionAccount is the dedicated unprivileged account that runs
	// bpb-session. A uid policy rule sends its traffic to the main table before
	// the tunnel rule, so Xray's outbound sockets never loop back into the tun.
	// The package provisions it; a missing account is a hard error.
	sessionAccount = "bpb-session"
	// sessionStateRoot holds one data directory per desktop user.
	sessionStateRoot = "/var/lib/bpb"
	// packagedAssets is the only runtime assets tree the packaged helper uses.
	// The session reopens this path by name after validation, so a path the
	// desktop user can replace must never reach it.
	packagedAssets = "/usr/lib/bpb/data/bpb"
	// sessionSysusersConfig is the packaged account definition, used only in
	// the remediation text of the missing-account error.
	sessionSysusersConfig = "/usr/lib/sysusers.d/bpb-session.conf"
)

// Options come from the command line.
type Options struct {
	Socket string
	Assets string
}

type frame struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Args   json.RawMessage `json:"args"`
}

type reply struct {
	ID     int    `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

type target struct {
	uid       int
	gid       int
	bypassUID int
	home      string
	dataHome  string
	// noSetGroups is set only by the rootless integration fixture. A gid-mapped
	// user namespace denies setgroups, so that fixture keeps the test user's
	// groups; the production path always clears the helper's groups.
	noSetGroups bool
}

type active struct {
	tunnel *netcfg.Tunnel
}

// Run starts the supervisor and blocks until the session exits. It is exported
// for the bpb-net command; run is the testable body.
func Run(opts Options) error {
	if os.Geteuid() != 0 {
		return errors.New("bpb-net must run as root")
	}
	if err := requirePackagedAssets(opts.Assets); err != nil {
		return err
	}
	return runWith(opts, sessionBinary, lockPath, sessionStateRoot, lookupSessionUser)
}

// requirePackagedAssets refuses any assets tree the desktop user could replace.
// validateAssets proves the leaves it opens, but the session opens the same path
// by name afterwards; only the package-owned tree is anchored against that.
func requirePackagedAssets(dir string) error {
	if filepath.Clean(dir) != packagedAssets {
		return fmt.Errorf("--assets must be %s", packagedAssets)
	}
	return nil
}

type sessionUserFunc func(appUID int, stateRoot string) (target, error)

func runWith(opts Options, sessionBinaryPath, lockPathValue, stateRoot string, sessionUserFor sessionUserFunc) error {
	unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0)
	if os.Getppid() == 1 {
		return errors.New("the parent that authorized bpb-net is gone")
	}
	if opts.Socket == "" || opts.Assets == "" {
		return errors.New("--socket and --assets are required")
	}

	appUID, err := invokingUID(os.Getenv)
	if err != nil {
		return err
	}
	app, err := lookupUser(appUID)
	if err != nil {
		return err
	}
	session, err := sessionUserFor(appUID, stateRoot)
	if err != nil {
		return err
	}
	if session.uid <= 0 || session.gid <= 0 {
		return errors.New("the session must run as a nonroot user")
	}
	socket, err := openAppSocket(opts.Socket, app.uid)
	if err != nil {
		return err
	}
	defer socket.Close()
	assets, err := validateAssets(opts.Assets)
	if err != nil {
		return err
	}
	sessionFile, err := openSession(sessionBinaryPath)
	if err != nil {
		return err
	}
	defer sessionFile.Close()

	lock, err := acquireLock(lockPathValue)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := netcfg.CleanupStale(); err != nil {
		return fmt.Errorf("clean up stale networking: %w", err)
	}

	scope, err := netcfg.CreateSessionScope(appUID)
	if err != nil {
		return err
	}
	defer func() {
		if err := netcfg.RemoveSessionScope(scope); err != nil {
			log.Printf("bpb-net: %v", err)
		}
	}()

	listener, err := socket.listen(app)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer socket.remove()

	parent, child, err := socketpair()
	if err != nil {
		return err
	}
	defer parent.Close()

	cmd, err := sessionCommand(sessionBinaryPath, sessionFile, socket.path, assets, session, app.uid, child, listener)
	if err != nil {
		child.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		child.Close()
		return fmt.Errorf("start %s: %w", sessionBinaryPath, err)
	}
	child.Close()
	listener.Close()
	if err := netcfg.MoveProcessToScope(scope, cmd.Process.Pid); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return err
	}
	log.Printf("bpb-net: session %d started as uid %d in %s", cmd.Process.Pid, session.uid, scope)

	conn, err := net.FileConn(parent)
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return fmt.Errorf("control socket: %w", err)
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return errors.New("control socket is not a Unix socket")
	}

	return supervise(unixConn, cmd, session, scope)
}

// Cleanup removes networking objects left by a killed helper. It takes the same
// lock, so it never disturbs a live session.
func Cleanup() error {
	if os.Geteuid() != 0 {
		return errors.New("bpb-net must run as root")
	}
	lock, err := acquireLock(lockPath)
	if err != nil {
		return err
	}
	defer lock.Close()
	return netcfg.CleanupStale()
}

func supervise(conn *net.UnixConn, cmd *exec.Cmd, t target, scope string) error {
	requests := make(chan frame, 4)
	readErr := make(chan error, 1)
	go readRequests(conn, requests, readErr)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	var current *active
	cleanup := func() {
		if current != nil {
			if err := current.tunnel.Close(); err != nil {
				log.Printf("bpb-net: rollback: %v", err)
				// One retry through the same signature checks: a partial
				// rollback that keeps the fail-closed rule alive would cut the
				// host off after the session is gone.
				if cleanupErr := netcfg.CleanupStale(); cleanupErr != nil {
					log.Printf("bpb-net: rollback retry: %v", cleanupErr)
				}
			}
			current = nil
		}
	}
	defer cleanup()

	for {
		select {
		case sig := <-signals:
			log.Printf("bpb-net: %s, stopping", sig)
			terminate(cmd, done)
			killGroup(cmd.Process.Pid)
			cleanup()
			return nil

		case err := <-done:
			cleanup()
			killGroup(cmd.Process.Pid)
			if err == nil {
				return nil
			}
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				if code := exit.ExitCode(); code > 0 {
					return fmt.Errorf("session exited with code %d", code)
				}
				return nil
			}
			return fmt.Errorf("session: %w", err)

		case err := <-readErr:
			if err != nil && !errors.Is(err, io.EOF) {
				log.Printf("bpb-net: control socket: %v", err)
			}
			terminate(cmd, done)
			killGroup(cmd.Process.Pid)
			cleanup()
			return nil

		case req, ok := <-requests:
			if !ok {
				terminate(cmd, done)
				killGroup(cmd.Process.Pid)
				cleanup()
				return nil
			}
			if err := handle(conn, cmd, t, scope, &current, req); err != nil {
				log.Printf("bpb-net: %s: %v", req.Method, err)
			}

		case <-ticker.C:
			if current == nil {
				continue
			}
			if err := checkSessionProcess(cmd.Process.Pid, t, scope); err != nil {
				log.Printf("bpb-net: session left its cgroup: %v", err)
				terminate(cmd, done)
				killGroup(cmd.Process.Pid)
				cleanup()
				return fmt.Errorf("session left its cgroup: %w", err)
			}
		}
	}
}

func readRequests(conn *net.UnixConn, out chan<- frame, errCh chan<- error) {
	defer close(out)
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var f frame
		if err := json.Unmarshal(line, &f); err != nil {
			errCh <- fmt.Errorf("decode request: %w", err)
			return
		}
		out <- f
	}
	errCh <- scanner.Err()
}

func handle(conn *net.UnixConn, cmd *exec.Cmd, t target, scope string, current **active, f frame) error {
	switch f.Method {
	case "tun":
		if *current != nil {
			return send(conn, f.ID, nil, "a tunnel is already active", -1)
		}
		var req netcfg.Request
		if err := json.Unmarshal(f.Args, &req); err != nil {
			return send(conn, f.ID, nil, "tun: "+err.Error(), -1)
		}
		if req.PID != cmd.Process.Pid {
			return send(conn, f.ID, nil, "tun: request did not come from the session process", -1)
		}
		if err := checkSessionProcess(req.PID, t, scope); err != nil {
			return send(conn, f.ID, nil, "tun: "+err.Error(), -1)
		}
		if req.PerApp == "include" || req.PerApp == "exclude" || len(req.Apps) > 0 {
			return send(conn, f.ID, nil, "tun: per-app routing is not supported by the Linux backend", -1)
		}
		req.PerApp = ""
		req.Apps = nil
		req.Session = scope
		req.SessionUID = t.bypassUID
		tunnel, err := netcfg.Setup(req)
		if err != nil {
			return send(conn, f.ID, nil, "tun: "+err.Error(), -1)
		}
		result := map[string]any{
			"ok":         true,
			"ipv6":       tunnel.IPV6(),
			"dnsCapture": tunnel.DNSMode(),
			"dnsWarning": tunnel.DNSWarning(),
		}
		if err := send(conn, f.ID, result, "", tunnel.FD()); err != nil {
			_ = tunnel.Close()
			return err
		}
		if err := tunnel.CloseAfterSend(); err != nil {
			log.Printf("bpb-net: close local descriptor: %v", err)
		}
		*current = &active{tunnel: tunnel}
		return nil

	case "down":
		if *current == nil {
			return send(conn, f.ID, map[string]any{"ok": true}, "", -1)
		}
		err := (*current).tunnel.Close()
		*current = nil
		if err != nil {
			if cleanupErr := netcfg.CleanupStale(); cleanupErr != nil {
				log.Printf("bpb-net: rollback retry: %v", cleanupErr)
			}
			return send(conn, f.ID, nil, "rollback: "+err.Error(), -1)
		}
		return send(conn, f.ID, map[string]any{"ok": true}, "", -1)
	}
	return send(conn, f.ID, nil, "unknown method "+f.Method, -1)
}

func send(conn *net.UnixConn, id int, result any, errText string, fd int) error {
	r := reply{ID: id, Result: result, Error: errText}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if fd < 0 {
		return writeAll(conn, append(line, '\n'))
	}
	// A descriptor is delivered with the byte it was sent with. Write the JSON
	// without a terminator first, then send the single newline byte with the
	// descriptor, so the frame boundary and the descriptor always agree even
	// when the stream coalesces the two writes.
	if err := writeAll(conn, line); err != nil {
		return err
	}
	n, _, err := conn.WriteMsgUnix([]byte{'\n'}, unix.UnixRights(fd), nil)
	if err == nil && n != 1 {
		err = io.ErrShortWrite
	}
	return err
}

// writeAll writes every byte even when the socket accepts a short write.
func writeAll(conn net.Conn, p []byte) error {
	for len(p) > 0 {
		n, err := conn.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func checkSessionProcess(pid int, t target, scope string) error {
	if pid <= 0 {
		return errors.New("invalid session pid")
	}
	if t.uid <= 0 {
		return errors.New("the session must not run as root")
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return fmt.Errorf("read session process: %w", err)
	}
	realUID, effectiveUID, realGID, effectiveGID := -1, -1, -1, -1
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			realUID, _ = strconv.Atoi(fields[1])
			effectiveUID, _ = strconv.Atoi(fields[2])
		case "Gid:":
			realGID, _ = strconv.Atoi(fields[1])
			effectiveGID, _ = strconv.Atoi(fields[2])
		}
	}
	if realUID != t.uid || effectiveUID != t.uid {
		return fmt.Errorf("session runs as uid %d/%d, expected %d", realUID, effectiveUID, t.uid)
	}
	if realGID != t.gid || effectiveGID != t.gid {
		return fmt.Errorf("session runs as gid %d/%d, expected %d", realGID, effectiveGID, t.gid)
	}
	actual, err := netcfg.ProcessCgroup(pid)
	if err != nil {
		return err
	}
	if actual != scope {
		return fmt.Errorf("session cgroup is %s, not %s", actual, scope)
	}
	return nil
}

func invokingUID(getenv func(string) string) (int, error) {
	raw := getenv("PKEXEC_UID")
	if raw == "" {
		return 0, errors.New("PKEXEC_UID is not set; run bpb-net through pkexec")
	}
	uid, err := strconv.Atoi(raw)
	if err != nil || uid <= 0 {
		return 0, fmt.Errorf("invalid PKEXEC_UID %q", raw)
	}
	return uid, nil
}

func lookupUser(uid int) (target, error) {
	if uid <= 0 {
		return target{}, fmt.Errorf("refusing to run the session as uid %d", uid)
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return target{}, fmt.Errorf("look up uid %d: %w", uid, err)
	}
	parsed, err := strconv.Atoi(u.Uid)
	if err != nil || parsed != uid {
		return target{}, fmt.Errorf("uid %d has an inconsistent passwd entry", uid)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return target{}, fmt.Errorf("uid %d has an invalid gid %q", uid, u.Gid)
	}
	if !filepath.IsAbs(u.HomeDir) {
		return target{}, fmt.Errorf("uid %d has an invalid home %q", uid, u.HomeDir)
	}
	if fi, err := os.Stat(u.HomeDir); err != nil || !fi.IsDir() {
		return target{}, fmt.Errorf("uid %d has no usable home %q", uid, u.HomeDir)
	}
	return target{uid: uid, gid: gid, home: u.HomeDir}, nil
}

// sessionIDs resolves the packaged session account. There is no fallback to a
// shared account: a missing identity is a packaging error the operator must fix,
// not something to paper over with uid 65534.
func sessionIDs() (uid, gid int, name string, err error) {
	u, err := user.Lookup(sessionAccount)
	if err != nil {
		return 0, 0, "", fmt.Errorf("the %s account is missing; install the bpb package or run systemd-sysusers %s: %w", sessionAccount, sessionSysusersConfig, err)
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return 0, 0, "", fmt.Errorf("%s has an invalid uid %q", sessionAccount, u.Uid)
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return 0, 0, "", fmt.Errorf("%s has an invalid gid %q", sessionAccount, u.Gid)
	}
	return uid, gid, u.Username, nil
}

func lookupSessionUser(appUID int, stateRoot string) (target, error) {
	if appUID <= 0 {
		return target{}, fmt.Errorf("refusing to serve uid %d", appUID)
	}
	uid, gid, _, err := sessionIDs()
	if err != nil {
		return target{}, err
	}
	if uid == appUID {
		return target{}, errors.New("the session must not run as the desktop user")
	}
	if !filepath.IsAbs(stateRoot) {
		return target{}, fmt.Errorf("session state root %q is not absolute", stateRoot)
	}
	if err := os.MkdirAll(stateRoot, 0o755); err != nil {
		return target{}, fmt.Errorf("create session state root: %w", err)
	}
	if fi, err := os.Lstat(stateRoot); err != nil {
		return target{}, fmt.Errorf("session state root: %w", err)
	} else if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !fi.IsDir() || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return target{}, fmt.Errorf("%s must be a root-owned directory that group and others cannot write", stateRoot)
	}
	data := filepath.Join(stateRoot, strconv.Itoa(appUID))
	if err := ensureSessionDataDir(data, uid, gid); err != nil {
		return target{}, err
	}
	return target{
		uid:       uid,
		gid:       gid,
		bypassUID: uid,
		home:      data,
		dataHome:  data,
	}, nil
}

// chownDir is a variable so a test can prove the exact ownership a fresh
// directory receives without running the helper as root.
var chownDir = unix.Fchown

// ensureSessionDataDir owns one plain directory per desktop user. A directory
// left by the old shared account is refused untouched: adopting it would need a
// recursive chown over session-writable, link-bearing data, and copying it
// would follow links the old account could have created. The operator moves it
// aside and the session creates a fresh directory.
func ensureSessionDataDir(data string, uid, gid int) error {
	// Mkdir is atomic and never follows a link. A fresh directory is owned by
	// root, so creation and reuse both continue through the same ownership step.
	if err := os.Mkdir(data, 0o700); err != nil && !os.IsExist(err) {
		return fmt.Errorf("create session data directory: %w", err)
	}
	fd, err := unix.Open(data, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s is not a plain directory: %w", data, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("session data directory: %w", err)
	}
	if st.Uid != 0 && int(st.Uid) != uid {
		return fmt.Errorf("%s is owned by uid %d, not %s; move it aside (mv %s %s.legacy), reconnect, and restore only files you trust from the backup", data, st.Uid, sessionAccount, data, data)
	}
	if err := chownDir(fd, uid, gid); err != nil {
		return fmt.Errorf("own session data directory: %w", err)
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		return fmt.Errorf("mode session data directory: %w", err)
	}
	return nil
}

// appSocket is the caller's socket directory, opened once and then only used
// through its descriptor. Root never resolves the caller's path again, so a
// rename or symlink swap between validation and use cannot redirect a bind,
// chown or unlink into another directory.
type appSocket struct {
	path string
	dir  *os.File
	name string
}

func (s *appSocket) Close() error { return s.dir.Close() }

func openAppSocket(path string, uid int) (*appSocket, error) {
	if path == "" {
		return nil, errors.New("--socket is required")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("--socket must be an absolute path")
	}
	clean := filepath.Clean(path)
	if len(clean) > 100 {
		return nil, errors.New("--socket is too long for a Unix socket")
	}
	name := filepath.Base(clean)
	if name == "/" || name == "." || name == ".." {
		return nil, errors.New("--socket must identify a socket inside a directory")
	}
	dirPath := filepath.Dir(clean)
	fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		unix.Close(fd)
		return nil, errors.New("the socket path's parent is not a directory")
	}
	if st.Uid != uint32(uid) {
		unix.Close(fd)
		return nil, errors.New("the socket directory must belong to the caller")
	}
	if st.Mode&0o077 != 0 {
		unix.Close(fd)
		return nil, errors.New("the socket directory must be private (0700)")
	}
	return &appSocket{path: clean, dir: os.NewFile(uintptr(fd), dirPath), name: name}, nil
}

// listen creates the app's socket inside the pinned directory. The process
// umask creates it 0600, then the exact inode is verified and chowned through an
// O_PATH descriptor, so a path swapped in the meantime cannot be followed.
func (s *appSocket) listen(app target) (*os.File, error) {
	fd := int(s.dir.Fd())
	var st unix.Stat_t
	switch err := unix.Fstatat(fd, s.name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case err == nil:
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return nil, errors.New("the socket path exists and is not a socket")
		}
		if int(st.Uid) != app.uid && int(st.Uid) != os.Geteuid() {
			return nil, errors.New("the existing socket belongs to another user")
		}
		if err := unix.Unlinkat(fd, s.name, 0); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	case !errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("inspect socket path: %w", err)
	}
	bound := filepath.Join("/proc/self/fd", strconv.Itoa(fd), s.name)
	umask := unix.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: bound, Net: "unix"})
	unix.Umask(umask)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", s.path, err)
	}
	ln.SetUnlinkOnClose(false)
	f, err := ln.File()
	ln.Close()
	if err != nil {
		return nil, fmt.Errorf("socket descriptor: %w", err)
	}
	if err := s.own(app); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *appSocket) own(app target) error {
	pfd, err := unix.Openat(int(s.dir.Fd()), s.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket permissions: %w", err)
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return fmt.Errorf("socket permissions: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0o777 != 0o600 {
		return errors.New("the new socket is not a private socket")
	}
	if err := unix.Fchownat(pfd, "", app.uid, app.gid, unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("socket ownership: %w", err)
	}
	return nil
}

// remove unlinks the socket entry, never another path or a link target.
func (s *appSocket) remove() {
	if err := unix.Unlinkat(int(s.dir.Fd()), s.name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		log.Printf("bpb-net: remove socket: %v", err)
	}
}

// executableAssets are the runtime binaries bpb-session may start from the
// assets tree. The session still opens them by path; the helper only proves the
// path is a root-owned, non-writable tree that the caller cannot replace.
var executableAssets = []string{"tor", "libtor.so", "lyrebird", "liblyrebird.so", "psiphon", "bpb-psiphon", "libpsiphon.so"}

// validateAssets verifies one assets tree. A path the unprivileged caller can
// replace must be pinned first (requirePackagedAssets): the session reopens the
// returned path by name.
func validateAssets(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("--assets is required")
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("--assets must be an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("assets: %w", err)
	}
	fd, err := unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("assets: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", fmt.Errorf("assets: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", errors.New("--assets is not a directory")
	}
	if st.Mode&0o022 != 0 {
		return "", errors.New("--assets must not be writable by group or others")
	}
	if int(st.Uid) != os.Geteuid() {
		return "", errors.New("--assets must be owned by the helper user")
	}
	for _, name := range executableAssets {
		if err := checkAssetBinary(fd, name); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func checkAssetBinary(dirFd int, name string) error {
	fd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("assets: %s: %w", name, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("assets: %s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		return fmt.Errorf("assets: %s must be a regular executable file", name)
	}
	if st.Mode&0o022 != 0 || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("assets: %s must be owned by the helper user and not writable by group or others", name)
	}
	return nil
}

// openSession validates the one executable the helper starts and returns an
// open descriptor to that inode. The descriptor is what gets executed later, so
// a rename between validation and start cannot exchange the binary.
func openSession(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s must be an absolute path", path)
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("bpb-session is not installed at %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		f.Close()
		return nil, fmt.Errorf("%s is not an executable regular file", path)
	}
	if st.Mode&0o022 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s must not be writable by group or others", path)
	}
	if int(st.Uid) != os.Geteuid() {
		f.Close()
		return nil, fmt.Errorf("%s must be owned by the helper user", path)
	}
	parent := filepath.Dir(path)
	pfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("bpb-session directory: %w", err)
	}
	defer unix.Close(pfd)
	var pst unix.Stat_t
	if err := unix.Fstat(pfd, &pst); err != nil {
		f.Close()
		return nil, fmt.Errorf("bpb-session directory: %w", err)
	}
	if pst.Mode&unix.S_IFMT != unix.S_IFDIR || int(pst.Uid) != os.Geteuid() || pst.Mode&0o022 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s must be in a directory owned by the helper user", path)
	}
	return f, nil
}

func sessionCommand(path string, binary *os.File, socket, assets string, t target, appUID int, child, listener *os.File) (*exec.Cmd, error) {
	extra := []*os.File{child, listener, binary}
	// ExtraFiles start at descriptor 3 and the child resolves the executable
	// through its inherited descriptor, not the caller-visible path.
	cmd := exec.Command(filepath.Join("/proc/self/fd", strconv.Itoa(3+len(extra)-1)), "--socket", socket, "--assets", assets)
	cmd.Args[0] = path
	cmd.Dir = "/"
	cmd.Env = childEnv(t, appUID)
	cmd.ExtraFiles = extra
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:         uint32(t.uid),
			Gid:         uint32(t.gid),
			NoSetGroups: t.noSetGroups,
			// With NoSetGroups false Go calls setgroups before dropping
			// privileges. An empty list clears the helper's root groups so the
			// session has only its primary gid.
			Groups: []uint32{},
		},
		Pdeathsig: syscall.SIGTERM,
		Setpgid:   true,
	}
	return cmd, nil
}

func childEnv(t target, appUID int) []string {
	env := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"BPB_NET_FD=3",
		"BPB_LISTEN_FD=4",
		"BPB_APP_UID=" + strconv.Itoa(appUID),
		"BPB_SHARED_DATA=1",
		"HOME=" + t.home,
		"XDG_DATA_HOME=" + t.dataHome,
	}
	if u, err := user.LookupId(strconv.Itoa(t.uid)); err == nil {
		env = append(env, "USER="+u.Username, "LOGNAME="+u.Username)
	}
	runtime := fmt.Sprintf("/run/user/%d", t.uid)
	if fi, err := os.Stat(runtime); err == nil && fi.IsDir() && fi.Mode().Perm()&0o077 == 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == t.uid {
			env = append(env, "XDG_RUNTIME_DIR="+runtime)
		}
	}
	for _, key := range []string{"LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func acquireLock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, fmt.Errorf("stat lock %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Mode&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("lock %s must be a regular file owned by the helper user with mode 0600", path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another BPB session is active (%s)", path)
	}
	_ = f.Truncate(0)
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	return f, nil
}

func socketpair() (*os.File, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("socketpair: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "bpb-net-parent"),
		os.NewFile(uintptr(fds[1]), "bpb-net-child"), nil
}

func terminate(cmd *exec.Cmd, done <-chan error) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-done:
		return
	case <-time.After(3 * time.Second):
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func killGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if syscall.Kill(-pid, 0) != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
