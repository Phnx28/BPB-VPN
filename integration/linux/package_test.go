package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type packageMeta struct {
	Format          string
	Name            string
	Version         string
	Release         string
	Arch            string
	Deps            string
	Scripts         string
	DebPostinstMode os.FileMode
	DebPostinst     string
}

type pkgEntry struct {
	Path    string
	Mode    os.FileMode
	Size    int64
	Symlink string
}

// TestPackageContent validates a real release package without installing or
// executing any file from it. It extracts the package into a temporary
// directory, checks the layout and bytes, and compares pinned runtime assets
// against the local real assets.
func TestPackageContent(t *testing.T) {
	path := os.Getenv("BPB_PACKAGE")
	if path == "" {
		t.Skip("BPB_PACKAGE is not set; this check needs a release package from CI or scripts/package_linux.sh")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("package: %v", err)
	}
	root := repoRoot(t)
	assetsDir := localAssetsDir(root)
	if !assetsAvailable(assetsDir) {
		t.Skipf("real local assets are unavailable at %s; cannot prove the package uses real assets", assetsDir)
	}
	meta, entries, dir := unpackPackage(t, abs)
	t.Logf("package: %+v", meta)

	if meta.Name != "bpb" {
		t.Errorf("package name is %q, want bpb", meta.Name)
	}
	if meta.Arch != "amd64" && meta.Arch != "x86_64" {
		t.Errorf("package architecture is %q, want amd64 or x86_64", meta.Arch)
	}
	pubVersion := pubspecVersion(t, root)
	if !strings.HasPrefix(meta.Version, pubVersion) {
		t.Errorf("package version %q does not start with pubspec version %q", meta.Version, pubVersion)
	}
	switch meta.Format {
	case ".rpm":
		for _, dep := range []string{"systemd", "nftables", "polkit", "gtk3", "libsecret"} {
			if !strings.Contains(meta.Deps, dep) {
				t.Errorf("RPM Requires missing %q", dep)
			}
		}
		if strings.Contains(meta.Deps, "libjvm.so") {
			t.Errorf("RPM Requires unexpectedly includes libjvm.so (from unused libdartjni.so)")
		}
		for _, needle := range []string{"systemd-sysusers", "/usr/lib/sysusers.d/bpb-session.conf", "bpb-session"} {
			if !strings.Contains(meta.Scripts, needle) {
				t.Errorf("RPM scriptlets missing %q", needle)
			}
		}
	case ".deb":
		for _, dep := range []string{"systemd", "nftables", "pkexec", "polkit", "libgtk-3-0", "libsecret-1-0"} {
			if !strings.Contains(meta.Deps, dep) {
				t.Errorf("DEB Depends missing %q", dep)
			}
		}
		if meta.DebPostinstMode == 0 {
			t.Error("DEB control archive missing ./postinst")
		} else if meta.DebPostinstMode.Perm() != 0o755 {
			t.Errorf("DEB ./postinst mode is %o, want 755", meta.DebPostinstMode.Perm())
		}
		for _, needle := range []string{"systemd-sysusers", "/usr/lib/sysusers.d/bpb-session.conf", "bpb-session"} {
			if !strings.Contains(meta.DebPostinst, needle) {
				t.Errorf("DEB ./postinst missing %q", needle)
			}
		}
	}
	if _, forbidden := entries["/usr/libexec/bpb-session"]; forbidden {
		t.Error("package must not install /usr/libexec/bpb-session")
	}
	if _, forbidden := entries["/usr/lib/bpb/lib/libdartjni.so"]; forbidden {
		t.Error("package must not install unused Android-only /usr/lib/bpb/lib/libdartjni.so")
	}

	expectations := []struct {
		path    string
		kind    string
		minSize int64
		exec    bool
		link    string
		json    bool
		elf     bool
		text    []string
	}{
		{path: "/usr/bin/bpb", kind: "symlink", link: "../lib/bpb/bpb"},
		{path: "/usr/lib/bpb/bpb", kind: "file", minSize: 8 << 10, exec: true, elf: true},
		{path: "/usr/lib/bpb/bpb-session", kind: "file", minSize: 10 << 20, exec: true, elf: true},
		{path: "/usr/lib/bpb/lib/libflutter_linux_gtk.so", kind: "file", minSize: 10 << 20},
		{path: "/usr/lib/bpb/lib/libapp.so", kind: "file", minSize: 100 << 10},
		{path: "/usr/lib/bpb/data/icudtl.dat", kind: "file", minSize: 512 << 10},
		{path: "/usr/lib/bpb/data/flutter_assets/AssetManifest.bin", kind: "file", minSize: 100},
		{path: "/usr/lib/bpb/data/bpb/geoip.dat", kind: "file", minSize: 1 << 20},
		{path: "/usr/lib/bpb/data/bpb/geosite.dat", kind: "file", minSize: 1 << 20},
		{path: "/usr/lib/bpb/data/bpb/tor", kind: "file", minSize: 1 << 20, exec: true, elf: true},
		{path: "/usr/lib/bpb/data/bpb/libevent-2.1.so.7", kind: "file", minSize: 100 << 10, elf: true},
		{path: "/usr/lib/bpb/data/bpb/libssl.so.3", kind: "file", minSize: 500 << 10, elf: true},
		{path: "/usr/lib/bpb/data/bpb/libcrypto.so.3", kind: "file", minSize: 1 << 20, elf: true},
		{path: "/usr/lib/bpb/data/bpb/lyrebird", kind: "file", minSize: 1 << 20, exec: true, elf: true},
		{path: "/usr/lib/bpb/data/bpb/tor_geoip", kind: "file", minSize: 1 << 20},
		{path: "/usr/lib/bpb/data/bpb/tor_geoip6", kind: "file", minSize: 1 << 20},
		{path: "/usr/lib/bpb/data/bpb/tor_pt_config.json", kind: "file", minSize: 2, json: true},
		{path: "/usr/lib/bpb/data/bpb/psiphon", kind: "file", minSize: 1 << 20, exec: true, elf: true},
		{path: "/usr/lib/bpb/data/bpb/psiphon_config.json", kind: "file", minSize: 2, json: true},
		{path: "/usr/lib/bpb/data/bpb/worker.min.js", kind: "file", minSize: 4 << 10},
		{path: "/usr/lib/bpb/data/bpb/LICENSE", kind: "file", minSize: 1 << 10},
		{path: "/usr/lib/bpb/data/bpb/VERSION", kind: "file", minSize: 1},
		{path: "/usr/libexec/bpb-net", kind: "file", minSize: 1 << 20, exec: true, elf: true},
		{path: "/usr/share/applications/com.bpb.bpb.desktop", kind: "file", text: []string{"Exec=bpb", "Icon=bpb"}},
		{path: "/usr/share/polkit-1/actions/org.bpb.net.policy", kind: "file", text: []string{`id="org.bpb.net.session"`, "/usr/libexec/bpb-net"}},
		{path: "/usr/lib/sysusers.d/bpb-session.conf", kind: "file", minSize: 10, text: []string{"u bpb-session", "/var/lib/bpb"}},
		{path: "/usr/share/metainfo/com.bpb.bpb.metainfo.xml", kind: "file"},
		{path: "/usr/share/icons/hicolor/192x192/apps/bpb.png", kind: "file", minSize: 1 << 10},
		{path: "/usr/share/licenses/bpb/LICENSE", kind: "file", minSize: 1 << 10},
		{path: "/usr/share/licenses/bpb/tor/tor.txt", kind: "file", minSize: 100},
	}

	for _, want := range expectations {
		entry, ok := entries[want.path]
		if !ok {
			t.Errorf("missing %s", want.path)
			continue
		}
		switch want.kind {
		case "symlink":
			if entry.Mode&os.ModeSymlink == 0 {
				t.Errorf("%s is not a symlink", want.path)
			} else if entry.Symlink != want.link {
				t.Errorf("%s points to %q, want %q", want.path, entry.Symlink, want.link)
			}
			continue
		case "file":
			if !entry.Mode.IsRegular() {
				t.Errorf("%s is not a regular file", want.path)
				continue
			}
			if entry.Mode.Perm()&0o022 != 0 {
				t.Errorf("%s is group or world writable (%o)", want.path, entry.Mode.Perm())
			}
			if entry.Size < want.minSize {
				t.Errorf("%s is %d bytes, want at least %d", want.path, entry.Size, want.minSize)
			}
			if want.exec && entry.Mode.Perm()&0o111 == 0 {
				t.Errorf("%s is not executable", want.path)
			}
		}
		if want.elf {
			head := readHead(t, filepath.Join(dir, strings.TrimPrefix(want.path, "/")), 4)
			if !bytes.Equal(head, []byte{0x7f, 'E', 'L', 'F'}) {
				t.Errorf("%s is not an ELF file", want.path)
			}
		}
		if want.json {
			data := readFile(t, filepath.Join(dir, strings.TrimPrefix(want.path, "/")))
			if !json.Valid(data) {
				t.Errorf("%s is not valid JSON", want.path)
			}
		}
		if len(want.text) > 0 {
			data := string(readFile(t, filepath.Join(dir, strings.TrimPrefix(want.path, "/"))))
			for _, needle := range want.text {
				if !strings.Contains(data, needle) {
					t.Errorf("%s does not contain %q", want.path, needle)
				}
			}
		}
	}

	// The package's VERSION file must match the pubspec version.
	if entry, ok := entries["/usr/lib/bpb/data/bpb/VERSION"]; ok && entry.Mode.IsRegular() {
		data := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "usr/lib/bpb/data/bpb/VERSION"))))
		if data != pubVersion {
			t.Errorf("runtime VERSION is %q, want %q", data, pubVersion)
		}
	}

	// The pinned assets are checked against the real local copies. A synthetic
	// or placeholder file fails here even when its name and size look right.
	compareAssets(t, assetsDir, dir)
}

func unpackPackage(t *testing.T, path string) (packageMeta, map[string]pkgEntry, string) {
	t.Helper()
	dir := t.TempDir()
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".rpm":
		meta := rpmMeta(t, path)
		meta.Format = ext
		extractRPM(t, path, dir)
		return meta, walkEntries(t, dir), dir
	case ".deb":
		skipIfMissing(t, "ar", "tar")
		meta := debMeta(t, path)
		meta.Format = ext
		extractDEB(t, path, dir)
		return meta, walkEntries(t, dir), dir
	default:
		t.Fatalf("unsupported package extension %q; want .rpm or .deb", ext)
		return packageMeta{}, nil, ""
	}
}

func rpmMeta(t *testing.T, path string) packageMeta {
	t.Helper()
	skipIfMissing(t, "rpm")
	out := run(t, "", "rpm", "-qp", "--queryformat", "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n", path)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("rpm query output %q", out)
	}
	deps := run(t, "", "rpm", "-qpR", path)
	scripts := run(t, "", "rpm", "-qp", "--scripts", path)
	return packageMeta{Name: lines[0], Version: lines[1], Release: lines[2], Arch: lines[3], Deps: deps, Scripts: scripts}
}

func debMeta(t *testing.T, path string) packageMeta {
	t.Helper()
	tmp := t.TempDir()
	member := debMember(t, path, "control.tar")
	control := filepath.Join(tmp, member)
	writeArMember(t, path, member, control)
	controlDir := filepath.Join(tmp, "control")
	if err := os.MkdirAll(controlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	run(t, controlDir, "tar", "-xf", control)
	out := string(readFile(t, filepath.Join(controlDir, "control")))
	meta := packageMeta{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Package":
			meta.Name = strings.TrimSpace(value)
		case "Version":
			meta.Version = strings.TrimSpace(value)
		case "Architecture":
			meta.Arch = strings.TrimSpace(value)
		case "Depends":
			meta.Deps = strings.TrimSpace(value)
		}
	}
	if meta.Name == "" || meta.Version == "" || meta.Arch == "" {
		t.Fatalf("could not read the DEB control file: %q", out)
	}
	if info, err := os.Lstat(filepath.Join(controlDir, "postinst")); err == nil && info.Mode().IsRegular() {
		meta.DebPostinstMode = info.Mode()
		meta.DebPostinst = string(readFile(t, filepath.Join(controlDir, "postinst")))
	}
	return meta
}

func extractRPM(t *testing.T, path, dir string) {
	t.Helper()
	for _, tool := range []string{"rpm2cpio", "cpio"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed; cannot unpack the RPM on this host", tool)
		}
	}
	archive := filepath.Join(t.TempDir(), "payload.cpio")
	out, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	unpack := exec.Command("rpm2cpio", path)
	unpack.Stdout = out
	var stderr bytes.Buffer
	unpack.Stderr = &stderr
	if err := unpack.Run(); err != nil {
		out.Close()
		t.Fatalf("rpm2cpio: %v\n%s", err, stderr.String())
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	cpio := exec.Command("cpio", "--quiet", "-idm", "--no-absolute-filenames")
	cpio.Dir = dir
	in, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	cpio.Stdin = in
	if data, err := cpio.CombinedOutput(); err != nil {
		t.Fatalf("cpio: %v\n%s", err, data)
	}
}

func extractDEB(t *testing.T, path, dir string) {
	t.Helper()
	member := debMember(t, path, "data.tar")
	archive := filepath.Join(t.TempDir(), "data.tar")
	writeArMember(t, path, member, archive)
	run(t, dir, "tar", "-xf", archive, "--no-same-owner")
}

func debMember(t *testing.T, path, prefix string) string {
	t.Helper()
	out := run(t, "", "ar", "t", path)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(line, prefix+".") {
			return line
		}
	}
	t.Fatalf("%s has no %s member", path, prefix)
	return ""
}

func writeArMember(t *testing.T, path, member, dst string) {
	t.Helper()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ar", "p", path, member)
	cmd.Stdout = out
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		out.Close()
		t.Fatalf("ar p %s: %v\n%s", member, err, stderr.String())
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func walkEntries(t *testing.T, dir string) map[string]pkgEntry {
	t.Helper()
	entries := make(map[string]pkgEntry)
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		entry := pkgEntry{Path: "/" + filepath.ToSlash(rel), Mode: info.Mode(), Size: info.Size()}
		if info.Mode()&os.ModeSymlink != 0 {
			entry.Symlink, _ = os.Readlink(path)
		}
		entries[entry.Path] = entry
		return nil
	})
	if err != nil {
		t.Fatalf("walk extracted package: %v", err)
	}
	return entries
}

func localAssetsDir(root string) string {
	if dir := os.Getenv("BPB_ASSETS"); dir != "" {
		return dir
	}
	return filepath.Join(root, "build", "linux", "assets")
}

func assetsAvailable(local string) bool {
	for _, name := range []string{
		"geoip.dat", "geosite.dat", "tor", "lyrebird",
		"libevent-2.1.so.7", "libssl.so.3", "libcrypto.so.3",
		"tor_geoip", "tor_geoip6", "tor_pt_config.json",
		"psiphon", "psiphon_config.json", "worker.min.js",
	} {
		fi, err := os.Stat(filepath.Join(local, name))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return false
		}
	}
	return true
}

func compareAssets(t *testing.T, local, dir string) {
	t.Helper()
	pinned := []string{
		"geoip.dat", "geosite.dat", "tor", "lyrebird",
		"libevent-2.1.so.7", "libssl.so.3", "libcrypto.so.3",
		"tor_geoip", "tor_geoip6", "tor_pt_config.json",
		"psiphon", "psiphon_config.json", "worker.min.js",
	}
	for _, name := range pinned {
		wantPath := filepath.Join(local, name)
		want, err := os.ReadFile(wantPath)
		if err != nil {
			t.Logf("not compared: real local asset %s is unavailable", wantPath)
			continue
		}
		got, err := os.ReadFile(filepath.Join(dir, "usr/lib/bpb/data/bpb", name))
		if err != nil {
			t.Errorf("read packaged %s: %v", name, err)
			continue
		}
		// rpmbuild strips ELF payloads, so a binary never matches byte for byte.
		isELF := len(want) >= 4 && bytes.Equal(want[:4], []byte{0x7f, 'E', 'L', 'F'})
		if isELF {
			if len(got) < 4 || !bytes.Equal(got[:4], []byte{0x7f, 'E', 'L', 'F'}) {
				t.Errorf("%s is not an ELF file in the package", name)
				continue
			}
			// Stripping only removes data. A large gap means a different build.
			if len(got) < len(want)*3/4 {
				t.Errorf("%s is %d bytes, real asset is %d: a different build", name, len(got), len(want))
			}
			continue
		}
		wantSum := sha256.Sum256(want)
		gotSum := sha256.Sum256(got)
		if !bytes.Equal(wantSum[:], gotSum[:]) {
			t.Errorf("%s differs from the real local asset (package %s, local %s)",
				name, hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
		}
	}
}

func readHead(t *testing.T, path string, n int) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Errorf("open %s: %v", path, err)
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	if _, err := io.ReadFull(f, buf); err != nil {
		t.Errorf("read %s: %v", path, err)
		return nil
	}
	return buf
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("read %s: %v", path, err)
		return nil
	}
	return data
}

func run(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}

func skipIfMissing(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed; cannot validate this package format on this host", name)
		}
	}
}

func pubspecVersion(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "pubspec.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "version:") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "version:"))
			if i := strings.IndexByte(value, '+'); i >= 0 {
				value = value[:i]
			}
			if value == "" {
				break
			}
			return value
		}
	}
	t.Fatal("pubspec.yaml has no version")
	return ""
}
