package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// findBinary looks for a runtime binary in the places the package and a
// tarball install put it. Android's libtor.so / libpsiphon.so names are accepted
// for unpacked expert bundles.
func findBinary(env string, names []string, assets string) string {
	if v := os.Getenv(env); v != "" {
		if isExecutable(v) {
			return v
		}
		return ""
	}
	exe, _ := os.Executable()
	dirs := []string{assets}
	if exe != "" {
		dirs = append(dirs, filepath.Dir(exe))
	}
	for _, dir := range dirs {
		for _, name := range names {
			p := filepath.Join(dir, name)
			if isExecutable(p) {
				return p
			}
		}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func torBinary(assets string) string {
	return findBinary("BPB_TOR", []string{"tor", "libtor.so"}, assets)
}

func lyrebirdBinary(assets string) string {
	return findBinary("BPB_LYREBIRD", []string{"lyrebird", "liblyrebird.so"}, assets)
}

func psiphonBinary(assets string) string {
	return findBinary("BPB_PSIPHON", []string{"bpb-psiphon", "psiphon", "libpsiphon.so"}, assets)
}

// binaryVersion runs `binary -version` or `--version` and returns its first
// non-empty line, or "" when it cannot run.
func binaryVersion(ctx context.Context, binary string, args ...string) string {
	if binary == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()
	for _, line := range strings.Split(out.String(), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}
