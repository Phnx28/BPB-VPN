package main

import (
	"crypto/sha256"
	"regexp"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"bpb/integration/linux/internal/probe"
)

// TestSessionProxy is the host-side acceptance test. It builds the real
// bpb-session from ../../core, supplies real runtime assets, and drives it as
// an unprivileged user.
func TestSessionProxy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("run this test as an unprivileged user; proxy mode must not need root")
	}
	root := repoRoot(t)
	bin := buildSession(t, root)
	assets := realAssets(t, root)

	work := t.TempDir()
	res, err := probe.Run(t.Context(), probe.Options{
		Session: bin,
		Assets:  assets,
		Work:    work,
		Methods: bridgeMethods(t, root),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("evidence: %+v", res)
	if len(res.UnknownMethods) > 0 {
		t.Fatalf("the session does not know methods the desktop bridge sends: %v", res.UnknownMethods)
	}
	if res.MethodsCalled < 20 {
		t.Fatalf("only %d bridge methods were checked; the scan found too few", res.MethodsCalled)
	}
	if !res.VPNModeDenied {
		t.Fatal("VPN mode without bpb-net was not refused")
	}
	if !res.TCPEcho || !res.UDPEcho {
		t.Fatal("an echo path did not carry the probe payload")
	}
	if res.ExitCode != 0 {
		t.Fatalf("bpb-session exit code is %d after client EOF", res.ExitCode)
	}
	if !res.UnixSocketRemoved || !res.TCPListenerClosed {
		t.Fatalf("cleanup incomplete: socket removed=%v listener closed=%v", res.UnixSocketRemoved, res.TCPListenerClosed)
	}
	if info, err := os.Stat(bin); err != nil {
		t.Fatal(err)
	} else if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		t.Fatalf("%s has a setuid or setgid bit", bin)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func buildSession(t *testing.T, root string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "bpb-session")
	cmd := exec.Command("go", "build",
		"-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid= -checklinkname=0",
		"-o", out, "./cmd/bpb-session")
	cmd.Dir = filepath.Join(root, "core")
	env := os.Environ()
	if os.Getenv("GOTOOLCHAIN") == "" {
		env = append(env, "GOTOOLCHAIN=go1.27.0")
	}
	cmd.Env = env
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build bpb-session: %v\n%s", err, data)
	}
	sum, err := fileSHA256(out)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("built %s sha256=%s", out, sum)
	return out
}

// realAssets returns a private directory with the four assets bpb-session
// copies at startup. It never mutates the repository's asset directory.
func realAssets(t *testing.T, root string) string {
	t.Helper()
	candidates := []string{os.Getenv("BPB_ASSETS"), filepath.Join(root, "build", "linux", "assets")}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if hasAssets(dir) {
			out := filepath.Join(t.TempDir(), "assets")
			if err := os.MkdirAll(out, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"geoip.dat", "geosite.dat", "tor_geoip", "tor_geoip6"} {
				if err := linkOrCopy(filepath.Join(dir, name), filepath.Join(out, name)); err != nil {
					t.Fatal(err)
				}
			}
			return out
		}
	}
	t.Skip("real runtime assets not found; set BPB_ASSETS or run scripts/prepare_linux_assets.sh")
	return ""
}

func hasAssets(dir string) bool {
	for _, name := range []string{"geoip.dat", "geosite.dat", "tor_geoip", "tor_geoip6"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return false
		}
	}
	return true
}

func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// bridgeMethods reads the request names out of the desktop backend. Scanning the
// bridge instead of keeping a second list in Go means a renamed or added call
// shows up here the moment it lands.
func bridgeMethods(t *testing.T, root string) []string {
	t.Helper()
	path := filepath.Join(root, "lib", "services", "desktop", "linux_bridge.dart")
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the bridge: %v", err)
	}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:session\.|_)request\(\s*'([a-zA-Z]+)'`),
		regexp.MustCompile(`_scannerControl\('([a-zA-Z]+)'\)`),
		regexp.MustCompile(`session\.call\(\s*'([a-zA-Z]+)'`),
	}
	seen := map[string]bool{}
	var methods []string
	for _, pattern := range patterns {
		for _, match := range pattern.FindAllStringSubmatch(string(source), -1) {
			name := match[1]
			if seen[name] {
				continue
			}
			seen[name] = true
			methods = append(methods, name)
		}
	}
	if len(methods) < 20 {
		t.Fatalf("found only %d bridge methods in %s", len(methods), path)
	}
	return methods
}
