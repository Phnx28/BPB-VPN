package supervisor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"bpb/linux/network/netcfg"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestOpenSession(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bpb-session")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := openSession(bin)
	if err != nil {
		t.Fatalf("openSession: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Fatalf("opened inode mode is %o", st.Mode)
	}
	if _, err := openSession(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing session binary was accepted")
	}

	if err := os.Chmod(bin, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := openSession(bin); err == nil {
		t.Fatal("a group-writable session binary was accepted")
	}

	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openSession(link); err == nil {
		t.Fatal("a symlink as the session binary was accepted")
	}

	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "bpb-session"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openSession(filepath.Join(shared, "bpb-session")); err == nil {
		t.Fatal("a session binary in a writable directory was accepted")
	}
}

func TestInvokingUID(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want int
		ok   bool
	}{
		{"pkexec user", map[string]string{"PKEXEC_UID": "1000"}, 1000, true},
		{"missing", nil, 0, false},
		{"root is not a caller", map[string]string{"PKEXEC_UID": "0"}, 0, false},
		{"negative", map[string]string{"PKEXEC_UID": "-1"}, 0, false},
		{"not a number", map[string]string{"PKEXEC_UID": "bob"}, 0, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			uid, err := invokingUID(func(key string) string { return test.env[key] })
			if test.ok && (err != nil || uid != test.want) {
				t.Fatalf("got (%d, %v), want (%d, nil)", uid, err, test.want)
			}
			if !test.ok && err == nil {
				t.Fatalf("expected an error, got uid %d", uid)
			}
		})
	}
}

func TestLookupUserFailsClosed(t *testing.T) {
	if _, err := lookupUser(0); err == nil {
		t.Fatal("uid 0 was accepted")
	}
	if _, err := lookupUser(1<<30 + 7); err == nil {
		t.Fatal("an unknown uid was accepted")
	}
}

func TestRunRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the test must run as an unprivileged user")
	}
	if err := Run(Options{}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("Run = %v", err)
	}
}

func TestOpenAppSocket(t *testing.T) {
	uid := os.Getuid()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "session.sock")

	s, err := openAppSocket(socket, uid)
	if err != nil || s.path != socket {
		t.Fatalf("private directory rejected: %q, %v", s.path, err)
	}
	s.Close()
	if _, err := openAppSocket(socket, uid+1); err == nil {
		t.Fatal("a socket directory owned by another user was accepted")
	}
	if _, err := openAppSocket("relative/session.sock", uid); err == nil {
		t.Fatal("a relative socket path was accepted")
	}
	if _, err := openAppSocket("", uid); err == nil {
		t.Fatal("an empty socket path was accepted")
	}
	if _, err := openAppSocket(strings.Repeat("/a", 60)+"/x.sock", uid); err == nil {
		t.Fatal("an over-long socket path was accepted")
	}

	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openAppSocket(filepath.Join(shared, "session.sock"), uid); err == nil {
		t.Fatal("a world-readable socket directory was accepted")
	}

	// The final directory component must be a real directory, not a symlink the
	// caller could repoint after validation.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openAppSocket(filepath.Join(link, "session.sock"), uid); err == nil {
		t.Fatal("a symlinked socket directory was accepted")
	}

	regular := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := openAppSocket(regular, uid)
	if err != nil {
		t.Fatalf("a regular file at the socket path was rejected before listen: %v", err)
	}
	defer rs.Close()
	if _, err := rs.listen(target{uid: uid, gid: os.Getgid()}); err == nil {
		t.Fatal("a regular file at the socket path was accepted")
	}
}

func TestListenAppSocket(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "session.sock")
	s, err := openAppSocket(socket, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	app := target{uid: uid, gid: gid}

	listener, err := s.listen(app)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener.Close()
	fi, err := os.Lstat(socket)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 || int(st.Uid) != uid || int(st.Gid) != gid {
		t.Fatalf("socket = %v uid=%d gid=%d", fi.Mode(), st.Uid, st.Gid)
	}

	// A stale socket from a dead run is replaced with a fresh one.
	listener, err = s.listen(app)
	if err != nil {
		t.Fatalf("replace stale socket: %v", err)
	}
	listener.Close()
	s.remove()
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatal("the socket entry survived remove")
	}
}

func TestSessionAccountResolves(t *testing.T) {
	uid, gid, name, err := sessionIDs()
	if err != nil {
		// The test host need not have the package account, but the failure must
		// point at the provisioning step instead of falling back to nobody.
		if !strings.Contains(err.Error(), sessionAccount) || !strings.Contains(err.Error(), sessionSysusersConfig) {
			t.Fatalf("missing account error is not actionable: %v", err)
		}
		return
	}
	if uid <= 0 || gid <= 0 || name != sessionAccount {
		t.Fatalf("session account = %q uid=%d gid=%d", name, uid, gid)
	}
}

func TestEnsureSessionDataDir(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	root := t.TempDir()
	data := filepath.Join(root, "1000")
	if err := ensureSessionDataDir(data, uid, gid); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(data)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("data directory mode = %o, want 0700", fi.Mode().Perm())
	}
	if err := ensureSessionDataDir(data, uid, gid); err != nil {
		t.Fatalf("second call: %v", err)
	}

	// A fresh directory is created by root, so the create branch must hand it
	// to the session account. A supplementary group lets an unprivileged test
	// observe a real ownership change; uid is already the test user's.
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	altGID := -1
	for _, g := range groups {
		if g != gid {
			altGID = g
			break
		}
	}
	if altGID < 0 {
		t.Log("no supplementary group available; ownership of a fresh directory was not checked")
	} else {
		fresh := filepath.Join(root, "fresh")
		if err := ensureSessionDataDir(fresh, uid, altGID); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(fresh)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != uid || int(st.Gid) != altGID || fi.Mode().Perm() != 0o700 {
			t.Fatalf("fresh directory = uid %d gid %d mode %o, want %d:%d 0700", st.Uid, st.Gid, fi.Mode().Perm(), uid, altGID)
		}
	}

	// A directory left by another account is refused and left untouched.
	keep := filepath.Join(data, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ensureSessionDataDir(data, uid+1, gid)
	if err == nil {
		t.Fatal("a directory owned by another account was adopted")
	}
	if !strings.Contains(err.Error(), "move it aside") {
		t.Fatalf("refusal is not actionable: %v", err)
	}
	if _, statErr := os.Stat(keep); statErr != nil {
		t.Fatalf("refused directory was modified: %v", statErr)
	}

	link := filepath.Join(root, "link")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureSessionDataDir(link, uid, gid); err == nil {
		t.Fatal("a symlinked data directory was accepted")
	}
}

// TestEnsureSessionDataDirOwnsFreshDirectory proves the create branch chowns a
// fresh directory with the session's uid and gid. It injects the chown because
// an unprivileged test cannot create a directory owned by root, and the real
// different-gid path is covered by TestEnsureSessionDataDir where a
// supplementary group is available.
func TestEnsureSessionDataDirOwnsFreshDirectory(t *testing.T) {
	wantUID, wantGID := os.Getuid(), os.Getgid()+1
	called := false
	original := chownDir
	chownDir = func(fd, u, g int) error {
		called = true
		if u != wantUID || g != wantGID {
			t.Errorf("chown(%d, %d), want (%d, %d)", u, g, wantUID, wantGID)
		}
		return nil
	}
	t.Cleanup(func() { chownDir = original })

	data := filepath.Join(t.TempDir(), "1000")
	if err := ensureSessionDataDir(data, wantUID, wantGID); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("a fresh session data directory was created without being handed to the session account")
	}
	fi, err := os.Stat(data)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("fresh directory mode = %o, want 0700", fi.Mode().Perm())
	}
}

func TestRequirePackagedAssets(t *testing.T) {
	for _, dir := range []string{packagedAssets, packagedAssets + "/", "/usr/lib/bpb/data/./bpb"} {
		if err := requirePackagedAssets(dir); err != nil {
			t.Fatalf("%q was rejected: %v", dir, err)
		}
	}
	for _, dir := range []string{"", "/usr/lib/bpb/data", "/usr/share/bpb", "/tmp/assets", "usr/lib/bpb/data/bpb"} {
		if err := requirePackagedAssets(dir); err == nil {
			t.Fatalf("%q was accepted over the packaged assets tree", dir)
		}
	}
}

// TestRunWithFailsBeforeTouchingNetworking pins the clean-install failure path:
// an unusable assets tree is refused before the lock, stale-state cleanup and
// session scope, so a rejected start leaves no socket and no network work.
func TestRunWithFailsBeforeTouchingNetworking(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runWith is exercised with an unprivileged caller")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(t.TempDir(), "bpb-net.lock")
	t.Setenv("PKEXEC_UID", strconv.Itoa(os.Getuid()))
	err := runWith(
		Options{Socket: filepath.Join(dir, "session.sock"), Assets: filepath.Join(dir, "missing")},
		"/usr/lib/bpb/bpb-session", lock, t.TempDir(),
		func(int, string) (target, error) {
			return target{uid: os.Getuid(), gid: os.Getgid()}, nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "assets") {
		t.Fatalf("runWith = %v, want an assets error", err)
	}
	if _, statErr := os.Stat(lock); !os.IsNotExist(statErr) {
		t.Fatal("the helper took its lock before validating assets")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "session.sock")); !os.IsNotExist(statErr) {
		t.Fatal("the helper created its socket before validating assets")
	}
}

func TestValidateAssets(t *testing.T) {
	dir := t.TempDir()
	if got, err := validateAssets(dir); err != nil || got != dir {
		t.Fatalf("valid assets rejected: %q, %v", got, err)
	}
	if _, err := validateAssets("relative"); err == nil {
		t.Fatal("a relative assets path was accepted")
	}
	if _, err := validateAssets("/does/not/exist"); err == nil {
		t.Fatal("a missing assets directory was accepted")
	}

	shared := filepath.Join(t.TempDir(), "assets")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	tor := filepath.Join(shared, "tor")
	if err := os.WriteFile(tor, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := validateAssets(shared); err != nil {
		t.Fatalf("a private assets tree with an executable was rejected: %v", err)
	}
	if err := os.Chmod(tor, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := validateAssets(shared); err == nil {
		t.Fatal("a group-writable executable asset was accepted")
	}
	if err := os.Remove(tor); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "tor")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(shared, "tor")); err != nil {
		t.Fatal(err)
	}
	if _, err := validateAssets(shared); err == nil {
		t.Fatal("a symlinked executable asset was accepted")
	}
	if err := os.Remove(filepath.Join(shared, "tor")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := validateAssets(shared); err == nil {
		t.Fatal("a group-writable assets directory was accepted")
	}
}

func TestChildEnvDropsDangerousVariables(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("LANG", "en_US.UTF-8")
	env := childEnv(target{uid: 1000, gid: 1000, home: "/home/test", dataHome: "/var/lib/bpb/1000"}, 1000)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "LD_PRELOAD") {
		t.Fatal("LD_PRELOAD was forwarded to the root session")
	}
	for _, want := range []string{
		"HOME=/home/test", "XDG_DATA_HOME=/var/lib/bpb/1000",
		"BPB_NET_FD=3", "BPB_LISTEN_FD=4", "BPB_APP_UID=1000", "LANG=en_US.UTF-8",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, joined)
		}
	}
}

func TestSessionCommandAlwaysDropsPrivileges(t *testing.T) {
	u, err := lookupUser(os.Getuid())
	if err != nil {
		t.Fatalf("lookup current user: %v", err)
	}
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, "fd")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	listener, err := os.CreateTemp(dir, "listen")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bin := filepath.Join(dir, "bpb-session")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	binary, err := openSession(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer binary.Close()
	cmd, err := sessionCommand("/usr/lib/bpb/bpb-session", binary, "/tmp/s.sock", "/tmp/assets", u, os.Getuid(), f, listener)
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != "/proc/self/fd/5" {
		t.Fatalf("executable path = %q, want the inherited descriptor", cmd.Path)
	}
	if cmd.Args[0] != "/usr/lib/bpb/bpb-session" {
		t.Fatalf("argv[0] = %q", cmd.Args[0])
	}
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil {
		t.Fatal("the session command has no credential")
	}
	cred := cmd.SysProcAttr.Credential
	if cred.Uid != uint32(u.uid) || cred.Gid != uint32(u.gid) {
		t.Fatalf("credential = %d:%d, want %d:%d", cred.Uid, cred.Gid, u.uid, u.gid)
	}
	if cred.Uid == 0 {
		t.Fatal("the session command would run as root")
	}
	if cred.NoSetGroups {
		t.Fatal("supplementary groups must be replaced, not inherited from the helper")
	}
	if len(cred.Groups) != 0 {
		t.Fatalf("session supplementary groups = %v, want a cleared set", cred.Groups)
	}
	if !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("process attributes = %+v", cmd.SysProcAttr)
	}
	if cmd.Dir != "/" {
		t.Fatalf("working directory = %q", cmd.Dir)
	}
	if len(cmd.ExtraFiles) != 3 || cmd.ExtraFiles[2] != binary {
		t.Fatalf("ExtraFiles = %d, want the helper, listener and executable descriptors", len(cmd.ExtraFiles))
	}
}

// TestPassTunFD needs CAP_NET_ADMIN and a writable user cgroup. Run it in a
// disposable namespace:
//
//	unshare --keep-caps --user --map-users=1000:1000:1 --map-groups=1000:1000:1 --net \
//	  env BPB_NET_TEST=1 go test ./internal/supervisor -run TestPassTunFD
func TestPassTunFD(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("supervisor integration test: run in a disposable user+net namespace")
	}
	if err := netcfg.CleanupStale(); err != nil {
		t.Fatal(err)
	}
	scope := makeTestScope(t)
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	})
	if err := netcfg.MoveProcessToScope(scope, child.Process.Pid); err != nil {
		t.Skipf("move child to the test cgroup: %v", err)
	}
	u := target{uid: os.Getuid(), gid: os.Getgid(), bypassUID: 0}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fds[0]), "parent")
	peerFile := os.NewFile(uintptr(fds[1]), "peer")
	parentConn, err := net.FileConn(parent)
	if err != nil {
		t.Fatal(err)
	}
	_ = parent.Close()
	peerConn, err := net.FileConn(peerFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = peerFile.Close()
	defer parentConn.Close()
	defer peerConn.Close()
	supervisorConn := parentConn.(*net.UnixConn)
	peer := peerConn.(*net.UnixConn)

	args, _ := json.Marshal(netcfg.Request{
		Dev: "xray0", MTU: 1400, PID: child.Process.Pid, PerApp: "off",
	})
	var current *active

	if err := handle(supervisorConn, child, u, scope, &current, frame{ID: 1, Method: "tun", Args: args}); err != nil {
		t.Fatal(err)
	}
	rep, fd := readReply(t, peer)
	if rep.Error != "" {
		t.Fatalf("tun reply: %s", rep.Error)
	}
	if fd < 0 {
		t.Fatal("no descriptor was passed")
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil || ifr.Name() != "xray0" {
		t.Fatalf("descriptor name = %q, %v", ifr.Name(), err)
	}
	if current == nil {
		t.Fatal("the supervisor did not record the tunnel")
	}

	if err := handle(supervisorConn, child, u, scope, &current, frame{ID: 2, Method: "down"}); err != nil {
		t.Fatal(err)
	}
	rep, downFD := readReply(t, peer)
	if rep.Error != "" || downFD >= 0 {
		t.Fatalf("down reply = %+v fd=%d", rep, downFD)
	}
	if current != nil {
		t.Fatal("the tunnel is still active after down")
	}
	_ = unix.Close(fd)
	if _, err := os.Stat("/sys/class/net/xray0"); !os.IsNotExist(err) {
		t.Fatal("xray0 survived rollback")
	}
}

// readReply reads one framed reply. The helper may coalesce the JSON with the
// descriptor-bearing newline, so it accumulates the stream until the terminator
// and keeps the descriptor that arrived with it.
func readReply(t *testing.T, conn *net.UnixConn) (reply, int) {
	t.Helper()
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4))
	var pending []byte
	fd := -1
	for {
		n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, buf[:n]...)
		if oobn > 0 {
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				t.Fatal(err)
			}
			for i := range msgs {
				rights, err := unix.ParseUnixRights(&msgs[i])
				if err == nil && len(rights) > 0 {
					fd = rights[0]
				}
			}
		}
		if end := bytes.IndexByte(pending, '\n'); end >= 0 {
			var r reply
			if err := json.Unmarshal(pending[:end], &r); err != nil {
				t.Fatalf("reply %q: %v", pending[:end], err)
			}
			return r, fd
		}
	}
}

// shortWriteConn accepts at most max bytes per Write. A max of 0 makes no
// progress at all.
type shortWriteConn struct {
	buf bytes.Buffer
	max int
	err error
}

func (c *shortWriteConn) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n := len(p)
	if n > c.max {
		n = c.max
	}
	c.buf.Write(p[:n])
	return n, nil
}

func (c *shortWriteConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *shortWriteConn) Close() error                     { return nil }
func (c *shortWriteConn) LocalAddr() net.Addr              { return nil }
func (c *shortWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *shortWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *shortWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *shortWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestWriteAllHandlesShortWrites(t *testing.T) {
	c := &shortWriteConn{max: 2}
	if err := writeAll(c, []byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if c.buf.String() != "abcdef" {
		t.Fatalf("short writes lost data: %q", c.buf.String())
	}
	if err := writeAll(&shortWriteConn{}, []byte("x")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("a stalled write = %v, want ErrShortWrite", err)
	}
	boom := errors.New("boom")
	if err := writeAll(&shortWriteConn{err: boom}, []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("a failed write = %v, want boom", err)
	}
}

func TestSendFramesDescriptorAtNewline(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fds[0]), "parent")
	peerFile := os.NewFile(uintptr(fds[1]), "peer")
	parentConn, err := net.FileConn(parent)
	if err != nil {
		t.Fatal(err)
	}
	_ = parent.Close()
	peerConn, err := net.FileConn(peerFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = peerFile.Close()
	defer parentConn.Close()
	defer peerConn.Close()
	conn := parentConn.(*net.UnixConn)
	peer := peerConn.(*net.UnixConn)

	payload, err := os.CreateTemp(t.TempDir(), "fd")
	if err != nil {
		t.Fatal(err)
	}
	defer payload.Close()
	if err := send(conn, 7, map[string]any{"ok": true}, "", int(payload.Fd())); err != nil {
		t.Fatal(err)
	}
	wantLine, err := json.Marshal(reply{ID: 7, Result: map[string]any{"ok": true}})
	if err != nil {
		t.Fatal(err)
	}

	// One byte at a time makes the framing explicit: the newline byte carries
	// the descriptor and the JSON before it has no terminator of its own.
	var line []byte
	gotFD := -1
	oob := make([]byte, unix.CmsgSpace(4))
	for {
		buf := make([]byte, 1)
		n, oobn, _, _, err := peer.ReadMsgUnix(buf, oob)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("read %d bytes", n)
		}
		if buf[0] == '\n' {
			if oobn == 0 {
				t.Fatal("the terminator did not carry the descriptor")
			}
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				t.Fatal(err)
			}
			for i := range msgs {
				rights, err := unix.ParseUnixRights(&msgs[i])
				if err == nil && len(rights) > 0 {
					gotFD = rights[0]
				}
			}
			break
		}
		line = append(line, buf[0])
	}
	if string(line) != string(wantLine) {
		t.Fatalf("payload = %q, want %q", line, wantLine)
	}
	if gotFD < 0 {
		t.Fatal("no descriptor was received")
	}
	_ = unix.Close(gotFD)
}

func makeTestScope(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`user-(\d+)\.slice`).FindStringSubmatch(string(b))
	if len(m) != 2 {
		t.Skip("the test process is not in a systemd user slice")
	}
	base := filepath.Join(netcfg.CgroupRoot, "user.slice", "user-"+m[1]+".slice", "user@"+m[1]+".service", "app.slice")
	if fi, err := os.Stat(base); err != nil || !fi.IsDir() {
		t.Skipf("no writable user app slice: %v", err)
	}
	dir := filepath.Join(base, "bpb-session-test-"+strconv.Itoa(os.Getpid())+"-"+strconv.FormatInt(time.Now().UnixNano(), 10)+".scope")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("create test cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	rel, err := filepath.Rel(netcfg.CgroupRoot, dir)
	if err != nil {
		t.Fatal(err)
	}
	return "/" + filepath.ToSlash(rel)
}

// TestIntegratedVPNTraffic runs the real bpb-session and bpb-net in a
// disposable user+net namespace. It sends an HTTP request through the TUN and
// checks that Xray carried it to the SOCKS outbound. It then repeats the start
// and stops it with SIGHUP and SIGKILL to prove rollback.
//
//	unshare --keep-caps --user --map-users=1000:1000:1 --map-groups=1000:1000:1 --net \
//	  env BPB_NET_TEST=1 go test ./internal/supervisor -run TestIntegratedVPNTraffic -v
func TestIntegratedVPNTraffic(t *testing.T) {
	if os.Getenv("BPB_NET_TEST") != "1" {
		t.Skip("integration test: run in a disposable user+net namespace")
	}
	assertDisposableNetns(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}

	repo, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "bpb-session")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/bpb-session")
	build.Dir = filepath.Join(repo, "core")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=go1.27.0", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bpb-session: %s: %v", out, err)
	}
	lock := filepath.Join(t.TempDir(), "bpb-net.lock")

	assets := t.TempDir()
	for _, name := range []string{"geoip.dat", "geosite.dat", "tor_geoip", "tor_geoip6"} {
		if err := os.WriteFile(filepath.Join(assets, name), []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PKEXEC_UID", strconv.Itoa(os.Getuid()))
	stateRoot := t.TempDir()
	dataHome := filepath.Join(stateRoot, "data")
	if err := os.Mkdir(dataHome, 0o755); err != nil {
		t.Fatal(err)
	}
	lastScope := ""
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		if lastScope != "" {
			t.Logf("session scope: %s", lastScope)
		}
		if b, err := os.ReadFile(filepath.Join(dataHome, "bpb", "xray.log")); err == nil {
			t.Logf("xray log:\n%s", b)
		}
		if out, err := exec.Command("nft", "list", "table", "inet", "bpb_net").CombinedOutput(); err == nil {
			t.Logf("nft table:\n%s", out)
		}
		if out, err := exec.Command("ip", "rule", "show").CombinedOutput(); err == nil {
			t.Logf("ip rule:\n%s", out)
		}
		if out, err := exec.Command("ip", "route", "show", "table", strconv.Itoa(netcfg.TableID)).CombinedOutput(); err == nil {
			t.Logf("table %d:\n%s", netcfg.TableID, out)
		}
		if out, err := exec.Command("ip", "route", "get", "203.0.113.10").CombinedOutput(); err == nil {
			t.Logf("route to 203.0.113.10:\n%s", out)
		}
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "vpn-ok")
	}))
	defer upstream.Close()
	socksPort, targets := startSocks(t, upstream.Listener.Addr().String(), "127.0.0.1:0")
	dnsAddr, dnsAsked := startTestDNS(t)
	dnsHost, dnsPortText, err := net.SplitHostPort(dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	dnsPort, err := strconv.Atoi(dnsPortText)
	if err != nil {
		t.Fatal(err)
	}

	socketDir := t.TempDir()
	if err := os.Chmod(socketDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(socketDir, "session.sock")
	config := fmt.Sprintf(`{
		"log":{"loglevel":"warning"},
		"dns":{"servers":[{"address":"%s","port":%d}]},
		"inbounds":[{"tag":"tun","protocol":"tun","settings":{"name":"xray0","MTU":1400}}],
		"outbounds":[
			{"tag":"dns-out","protocol":"dns","settings":{"rules":[{"action":"hijack"}]}},
			{"tag":"proxy","protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}
		],
		"routing":{"rules":[
			{"inboundTag":["tun"],"port":53,"outboundTag":"dns-out"},
			{"inboundTag":["tun"],"network":"tcp","outboundTag":"proxy"}
		]}
	}`, dnsHost, dnsPort, socksPort)

	// The test user is the only mapped uid in this namespace, so the session
	// process uses it. No bypass uid is passed here; the uid rule itself is
	// checked by the netcfg integration test. A gid-mapped user namespace
	// denies setgroups, so the fixture keeps the test user's groups; production
	// clears them.
	sessionFor := func(appUID int, root string) (target, error) {
		return target{
			uid: os.Getuid(), gid: os.Getgid(), bypassUID: 0,
			home: dataHome, dataHome: dataHome, noSetGroups: true,
		}, nil
	}

	start := func() (chan error, *net.UnixConn, *bufio.Reader, string) {
		done := make(chan error, 1)
		go func() {
			done <- runWith(Options{Socket: socket, Assets: assets}, bin, lock, stateRoot, sessionFor)
		}()
		conn, reader := waitForSession(t, socket, config)
		scope := sessionScope(t, socket)
		lastScope = scope
		return done, conn, reader, scope
	}

	// 1. Traffic through the TUN reaches the SOCKS outbound and the local HTTP server.
	done, conn, reader, scope := start()
	capture := filepath.Join(t.TempDir(), "vpn.pcap")
	tcpdump := exec.Command("timeout", "6", "tcpdump", "-i", "xray0", "-U", "-w", capture)
	if err := tcpdump.Start(); err != nil {
		t.Logf("tcpdump did not start: %v", err)
	} else {
		time.Sleep(300 * time.Millisecond)
	}
	requestThroughVPN(t, "203.0.113.10:80")
	select {
	case got := <-targets:
		if got != "203.0.113.10:80" {
			t.Fatalf("SOCKS target = %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Xray did not reach the SOCKS outbound")
	}
	// DNS sent to the tunnel address is hijacked by Xray and answered through
	// the dns outbound, so the name never leaves the host's resolver.
	if answer := queryDNSThroughVPN(t, netcfg.TunDNS+":53", "example.test"); answer != "203.0.113.7" {
		t.Fatalf("DNS answer = %q", answer)
	}
	if _, ok := dnsAsked.Load("example.test"); !ok {
		t.Fatal("the tunnel's dns outbound was not asked for the name")
	}
	if tcpdump.Process != nil {
		_ = tcpdump.Wait()
		out, err := exec.Command("tcpdump", "-r", capture, "-nn").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "203.0.113.10.80") {
			t.Fatalf("no captured traffic on xray0: %v\n%s", err, out)
		}
		t.Logf("captured traffic:\n%s", out)
	}
	stopSession(t, conn, reader)
	_ = conn.Close()
	waitDone(t, done)
	assertClean(t, scope)

	// 2. SIGHUP stops the session and rolls the tunnel back.
	done, conn, _, scope = start()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	waitDone(t, done)
	assertClean(t, scope)

	// 3. SIGKILL of the session rolls the tunnel back.
	done, conn, _, scope = start()
	pid := sessionPID(t, socket)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	waitDone(t, done)
	assertClean(t, scope)
}

var netnsPrepared bool

func assertDisposableNetns(t *testing.T) {
	t.Helper()
	if netnsPrepared {
		return
	}
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Skipf("cannot read the uid map: %v", err)
	}
	fields := strings.Fields(string(uidMap))
	if len(fields) < 3 || (fields[1] == "0" && fields[2] == "4294967295") {
		t.Skip("refusing to change routes in the host user namespace")
	}
	if out, err := exec.Command("ip", "link", "add", "bpb-e2e-probe", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("no CAP_NET_ADMIN in this namespace: %s: %v", out, err)
	}
	_ = exec.Command("ip", "link", "del", "bpb-e2e-probe").Run()
	if out, _ := exec.Command("ip", "route", "show", "default").CombinedOutput(); strings.TrimSpace(string(out)) != "" {
		t.Skip("refusing to change a network namespace that already has a default route")
	}
	if out, _ := exec.Command("ip", "-6", "route", "show", "default").CombinedOutput(); strings.TrimSpace(string(out)) != "" {
		t.Skip("refusing to change a network namespace that already has an IPv6 default route")
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("bring loopback up: %s: %v", out, err)
	}
	netnsPrepared = true
}

func startSocks(t *testing.T, upstream, listen string) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatalf("listen on %s: %v", listen, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	targets := make(chan string, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				head := make([]byte, 2)
				if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					b := make([]byte, 4)
					if _, err := io.ReadFull(br, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 4:
					b := make([]byte, 16)
					if _, err := io.ReadFull(br, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(br, l); err != nil {
						return
					}
					b := make([]byte, int(l[0]))
					if _, err := io.ReadFull(br, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				portBytes := make([]byte, 2)
				if _, err := io.ReadFull(br, portBytes); err != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(portBytes))
				target := net.JoinHostPort(host, strconv.Itoa(port))
				targets <- target
				if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				up, err := net.Dial("tcp", upstream)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(conn, up)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, targets
}

func waitForSession(t *testing.T, socket, config string) (*net.UnixConn, *bufio.Reader) {
	t.Helper()
	var conn *net.UnixConn
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err == nil {
			conn = c
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("bpb-session did not open its socket")
	}
	reader := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("initial state: %v", err)
	}
	req, _ := json.Marshal(map[string]any{
		"id": 1, "method": "start",
		"args": map[string]any{
			"config": config, "mtu": 1400, "perAppMode": "off",
			"verifyConnection": false, "remark": "e2e",
		},
	})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		t.Fatal(err)
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("reply %q: %v", line, err)
		}
		if e, ok := m["error"]; ok {
			t.Fatalf("start failed: %v", e)
		}
		data, ok := m["data"].(map[string]any)
		if m["event"] != "state" || !ok {
			continue
		}
		switch data["state"] {
		case "connected":
			return conn, reader
		case "disconnected":
			t.Fatalf("disconnected during start: %v", data)
		}
	}
}

func stopSession(t *testing.T, conn *net.UnixConn, reader *bufio.Reader) {
	t.Helper()
	if _, err := conn.Write([]byte(`{"id":2,"method":"stop"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		data, ok := m["data"].(map[string]any)
		if m["event"] == "state" && ok && data["state"] == "disconnected" {
			return
		}
	}
}

// startTestDNS answers every A query with 203.0.113.7 and records the names it
// was asked for. The tunnel's dns outbound talks to it, so a reply proves the
// query that entered the TUN was hijacked by Xray instead of leaving the host.
func startTestDNS(t *testing.T) (addr string, asked *sync.Map) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	asked = &sync.Map{}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			if len(query) < 12 {
				continue
			}
			if name, ok := dnsQuestionName(query); ok {
				asked.Store(name, true)
			}
			response := dnsAnswer(query)
			_, _ = pc.WriteTo(response, from)
		}
	}()
	return pc.LocalAddr().String(), asked
}

// dnsQuestionName decodes the first question name of a DNS message.
func dnsQuestionName(msg []byte) (string, bool) {
	i := 12
	labels := []string{}
	for i < len(msg) {
		length := int(msg[i])
		i++
		if length == 0 {
			return strings.Join(labels, "."), len(labels) > 0
		}
		if length > 63 || i+length > len(msg) {
			return "", false
		}
		labels = append(labels, string(msg[i:i+length]))
		i += length
	}
	return "", false
}

// dnsAnswer turns a query into a response with one A record.
func dnsAnswer(query []byte) []byte {
	questionEnd := 12
	for questionEnd < len(query) {
		length := int(query[questionEnd])
		questionEnd += 1 + length
		if length == 0 {
			questionEnd += 4 // qtype, qclass
			break
		}
	}
	if questionEnd > len(query) {
		return nil
	}
	response := append([]byte(nil), query[:questionEnd]...)
	response[2] = 0x81              // QR=1, RD=1
	response[3] = 0x80              // RA=1, RCODE=0
	response[6], response[7] = 0, 1 // ANCOUNT=1
	// name pointer to the question, type A, class IN, ttl 60, RDLENGTH 4, 203.0.113.7
	return append(response, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 203, 0, 113, 7)
}

// queryDNSThroughVPN sends an A query to addr and returns the resolved address.
func queryDNSThroughVPN(t *testing.T, addr, host string) string {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dns dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(host, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0x00, 0x01, 0x00, 0x01)
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("dns write: %v", err)
	}
	response := make([]byte, 512)
	n, err := conn.Read(response)
	if err != nil {
		t.Fatalf("no DNS answer through the tunnel: %v", err)
	}
	if n < 12 || response[0] != 0x12 || response[1] != 0x34 {
		t.Fatalf("unexpected DNS answer: %x", response[:n])
	}
	if n < 4 || response[3]&0x0F != 0 {
		t.Fatalf("DNS answer rcode = %d", response[3]&0x0F)
	}
	// The answer section ends with the address we served.
	if !bytes.Contains(response[:n], []byte{203, 0, 113, 7}) {
		t.Fatalf("DNS answer did not carry the served address: %x", response[:n])
	}
	return "203.0.113.7"
}

func requestThroughVPN(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(body), "vpn-ok") {
		t.Fatalf("response = %q", body)
	}
}

func sessionScope(t *testing.T, socket string) string {
	t.Helper()
	pid := sessionPID(t, socket)
	scope, err := netcfg.ProcessCgroup(pid)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func sessionPID(t *testing.T, socket string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), socket) {
			return pid
		}
	}
	t.Fatal("bpb-session process not found")
	return 0
}

func waitDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervisor: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("supervisor did not stop")
	}
}

func assertClean(t *testing.T, scope string) {
	t.Helper()
	if _, err := os.Stat("/sys/class/net/xray0"); !os.IsNotExist(err) {
		t.Fatal("xray0 survived rollback")
	}
	if _, err := os.Stat(netcfg.CgroupRoot + scope); !os.IsNotExist(err) {
		t.Fatalf("session cgroup %s survived rollback", scope)
	}
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Protocol == netcfg.RuleProtocol {
			t.Fatalf("BPB rule %d survived rollback", r.Priority)
		}
	}
	if out, err := exec.Command("nft", "list", "table", "inet", "bpb_net").CombinedOutput(); err == nil {
		t.Fatalf("nft table survived rollback: %s", out)
	}
}
