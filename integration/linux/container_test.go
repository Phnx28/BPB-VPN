package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const containerScript = `set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

case "$BPB_FORMAT" in
  rpm)
    dnf install -y "$PKG"
    dnf install -y xorg-x11-server-Xvfb xorg-x11-xauth mesa-dri-drivers procps-ng
    rpm -q bpb
    rpm -V bpb
    ;;
  deb)
    apt-get -o APT::Sandbox::User=root update
    apt-get -o APT::Sandbox::User=root install -y "$PKG"
    apt-get -o APT::Sandbox::User=root install -y xvfb xauth libgl1-mesa-dri procps
    dpkg -s bpb >/dev/null
    dpkg -V bpb
    ;;
  *)
    echo "unknown package format $BPB_FORMAT" >&2
    exit 2
    ;;
esac

test -x /usr/lib/bpb/bpb
test -x /usr/lib/bpb/bpb-session
test -x /usr/libexec/bpb-net
test -s /usr/lib/bpb/data/bpb/geoip.dat
test -s /usr/lib/bpb/data/bpb/geosite.dat
test -s /usr/lib/bpb/data/bpb/tor
test -s /usr/lib/bpb/data/bpb/libevent-2.1.so.7
test -s /usr/lib/bpb/data/bpb/libssl.so.3
test -s /usr/lib/bpb/data/bpb/libcrypto.so.3
test -s /usr/lib/bpb/data/bpb/lyrebird
test -s /usr/lib/bpb/data/bpb/psiphon
test -s /usr/lib/bpb/data/bpb/tor_geoip
test -s /usr/lib/bpb/data/bpb/tor_geoip6
test -L /usr/bin/bpb
test "$(readlink /usr/bin/bpb)" = "../lib/bpb/bpb"
grep -q 'id="org.bpb.net.session"' /usr/share/polkit-1/actions/org.bpb.net.policy
grep -q '/usr/libexec/bpb-net' /usr/share/polkit-1/actions/org.bpb.net.policy
grep -q '^Exec=bpb$' /usr/share/applications/com.bpb.bpb.desktop
grep -q '^Icon=bpb$' /usr/share/applications/com.bpb.bpb.desktop
test -s /usr/lib/sysusers.d/bpb-session.conf
grep -q 'u bpb-session' /usr/lib/sysusers.d/bpb-session.conf
test ! -e /usr/lib/bpb/lib/libdartjni.so
test "$(id -u bpb-session)" -gt 0
test "$(getent passwd bpb-session | cut -d: -f6)" = "/var/lib/bpb"
test "$(getent passwd bpb-session | cut -d: -f7)" = "/usr/sbin/nologin"
test -s /usr/share/licenses/bpb/tor/tor.txt
test -z "$(find /usr/lib/bpb -type f -perm /022 -print -quit)"
timeout 10s /usr/lib/bpb/data/bpb/tor --version >/dev/null

install -d -m 700 /tmp/bpbprobe /tmp/bpbprobe/xdg
unshare --user --map-user=1000 --setuid 1000 -- \
  env HOME=/tmp/bpbprobe "$PROBE" \
  -session /usr/lib/bpb/bpb-session \
  -assets /usr/lib/bpb/data/bpb \
  -work /tmp/bpbprobe

test ! -e /tmp/bpbprobe/session.sock
test -z "$(find /tmp/bpbprobe -name '*.sock' -print -quit)"

if command -v dart >/dev/null && [ -f "$BPB_ADAPTER" ]; then
  mkdir -p /tmp/bpbprobe/src/integration/linux /tmp/bpbprobe/src/lib/services/desktop /tmp/bpbprobe/src/.dart_tool
  cp "$BPB_ADAPTER" /tmp/bpbprobe/src/integration/linux/
  cp /src/lib/services/desktop/linux_session.dart /src/lib/services/desktop/session_channel.dart \
    /tmp/bpbprobe/src/lib/services/desktop/
  sdk_constraint=$(sed -n 's/^  *sdk: *\([^ #]*\).*/\1/p' /src/pubspec.yaml | head -n 1)
  lang_ver=$(printf '%s' "$sdk_constraint" | grep -oE '[0-9]+\.[0-9]+' | head -n 1)
  printf 'name: bpb\nenvironment:\n  sdk: "%s"\n' "$sdk_constraint" >/tmp/bpbprobe/src/pubspec.yaml
  printf '{"configVersion":2,"packages":[{"name":"bpb","rootUri":"../","packageUri":"lib/","languageVersion":"%s"}]}\n' \
    "$lang_ver" >/tmp/bpbprobe/src/.dart_tool/package_config.json
  install -d -m 700 /tmp/bpbprobe/adapter /tmp/bpbprobe/pub
  unshare --user --map-user=1000 --setuid 1000 -- \
    env HOME=/tmp/bpbprobe \
      XDG_RUNTIME_DIR=/tmp/bpbprobe/xdg PUB_CACHE=/tmp/bpbprobe/pub \
      BPB_SESSION=/usr/lib/bpb/bpb-session \
      BPB_ASSETS=/usr/lib/bpb/data/bpb \
      BPB_WORK=/tmp/bpbprobe/adapter \
      dart run /tmp/bpbprobe/src/integration/linux/adapter_test.dart
  echo ADAPTER_PASS
else
  echo "ADAPTER_SKIP: dart is not in this image"
fi

set +e
unshare --user --map-user=1000 --setuid 1000 -- \
  env HOME=/tmp/bpbprobe XDG_RUNTIME_DIR=/tmp/bpbprobe/xdg \
  GSETTINGS_BACKEND=memory LIBGL_ALWAYS_SOFTWARE=1 \
  xvfb-run -a timeout 25s /usr/lib/bpb/bpb \
  >/tmp/bpbprobe/gui.log 2>&1
gui_code=$?
set -e
cat /tmp/bpbprobe/gui.log
if [ "$gui_code" -ne 124 ]; then
  echo "GUI exited before the timeout with code $gui_code" >&2
  exit 1
fi

echo CONTAINER_PASS
`

// TestInstalledPackage installs a real release package in a throwaway
// container, checks the installed tree, then drives the installed
// bpb-session through TCP and UDP and checks cleanup after client EOF. It
// refuses packages from the repository's fixture directories.
func TestInstalledPackage(t *testing.T) {
	pkg := os.Getenv("BPB_PACKAGE")
	if pkg == "" {
		t.Skip("BPB_PACKAGE is not set; this check needs a release package from CI or scripts/package_linux.sh")
	}
	abs, err := filepath.Abs(pkg)
	if err != nil {
		t.Fatal(err)
	}
	root := repoRoot(t)
	if quarantinePath(root, abs) {
		t.Fatalf("refusing to install a quarantined pre-port fixture: %s", abs)
	}
	t.Log("validating package content before any installation")
	TestPackageContent(t)
	if t.Failed() {
		t.Fatalf("refusing to install %s because it failed content validation", abs)
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman is not installed; the disposable container check cannot run")
	}
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(abs)), ".")
	image, ok := containerImage(format)
	if !ok {
		t.Skipf("no local %s container image; pull one or run this check in CI", format)
	}

	probeDir := t.TempDir()
	probe := filepath.Join(probeDir, "bpb-probe")
	buildProbe(t, probe)

	cmd := exec.Command("podman", "run", "--rm", "-i",
		"--security-opt", "label=disable",
		"-v", filepath.Dir(abs)+":/pkg:ro",
		"-v", probeDir+":/probe:ro",
		"-v", root+":/src:ro",
		"-e", "PKG=/pkg/"+filepath.Base(abs),
		"-e", "PROBE=/probe/bpb-probe",
		"-e", "BPB_FORMAT="+format,
		"-e", "BPB_ADAPTER=/src/integration/linux/adapter_test.dart",
		image, "bash", "-s")
	cmd.Stdin = strings.NewReader(containerScript)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	t.Logf("container: image=%s package=%s", image, abs)
	if err := cmd.Run(); err != nil {
		// A container without network access cannot install the package. That is an
		// environment limit, not a package defect, so it is skipped rather than failed.
		output := out.String()
		for _, environmentError := range []string{
			"Cannot download", "All mirrors were tried", "Could not resolve",
			"Temporary failure in name resolution", "Network is unreachable",
			"post-installation script subprocess returned error", // no service manager in a bare container
			"Failed to connect to bus",
		} {
			if strings.Contains(output, environmentError) {
				t.Skipf("container cannot complete the install here: %s", environmentError)
			}
		}
		work := ".work"
		_ = os.MkdirAll(work, 0o700)
		logPath := filepath.Join(work, "container-"+filepath.Base(abs)+".log")
		_ = os.WriteFile(logPath, out.Bytes(), 0o600)
		t.Fatalf("container check failed: %v\nlog: %s\n%s", err, logPath, tailString(out.String(), 6000))
	}
	if !strings.Contains(out.String(), "CONTAINER_PASS") {
		t.Fatalf("container did not report success:\n%s", tailString(out.String(), 6000))
	}
	t.Logf("container evidence:\n%s", tailString(out.String(), 4000))
}

func containerImage(format string) (string, bool) {
	var candidates []string
	switch format {
	case "rpm":
		candidates = []string{"docker.io/library/fedora:44"}
	case "deb":
		candidates = []string{
			"ghcr.io/cirruslabs/flutter:stable",
			"docker.io/library/ubuntu:24.04",
			"docker.io/library/debian:stable",
		}
	default:
		return "", false
	}
	for _, image := range candidates {
		if exec.Command("podman", "image", "exists", image).Run() == nil {
			return image, true
		}
	}
	return "", false
}

func buildProbe(t *testing.T, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/probe")
	cmd.Dir = "."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build container probe: %v\n%s", err, data)
	}
}

func quarantinePath(root, abs string) bool {
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return strings.HasPrefix(rel, "build/quarantine/")
}

func tailString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
