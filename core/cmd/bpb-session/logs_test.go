package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogsTailAndSizes(t *testing.T) {
	dir := t.TempDir()
	l := newLogs(dir)
	l.clear()
	l.append(logXray, "one")
	l.appendRaw(logTor, "two")
	l.appendRaw(logPsiphon, strings.Repeat("x", 100))

	sizes := l.sizes()
	if sizes[logXray] == 0 || sizes[logTor] == 0 || sizes[logPsiphon] == 0 {
		t.Fatalf("sizes = %v", sizes)
	}
	if got := l.tail(logTor, 1024); got != "two\n" {
		t.Fatalf("tail = %q", got)
	}
	if got := l.tail(logXray, 1024); !strings.Contains(got, "[App] one") {
		t.Fatalf("xray tail = %q", got)
	}
	l.clear()
	if sizes := l.sizes(); sizes[logXray] != 0 || sizes[logTor] != 0 {
		t.Fatalf("sizes after clear = %v", sizes)
	}
}

func TestLogTailDropsPartialLine(t *testing.T) {
	dir := t.TempDir()
	l := newLogs(dir)
	l.appendRaw(logXray, strings.Repeat("a", 100))
	l.appendRaw(logXray, "last")
	got := l.tail(logXray, 20)
	if !strings.HasPrefix(got, "last") {
		t.Fatalf("tail = %q", got)
	}
}

func TestLogsUnknownNameFallsBack(t *testing.T) {
	l := newLogs(t.TempDir())
	if !strings.HasSuffix(l.path("../../etc/passwd"), filepath.Join("", "xray.log")) {
		t.Fatalf("path = %q", l.path("../../etc/passwd"))
	}
	if _, err := l.openAppend("../../etc/passwd"); err == nil {
		t.Fatal("openAppend accepted an unknown log")
	}
}

func TestSaveMitm(t *testing.T) {
	dir := t.TempDir()
	if mitmExists(dir) {
		t.Fatal("empty directory has a certificate")
	}
	if err := saveMitm(dir, "cert", "key"); err != nil {
		t.Fatal(err)
	}
	if !mitmExists(dir) {
		t.Fatal("certificate files missing")
	}
	fi, err := os.Stat(filepath.Join(dir, mitmKey))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o", fi.Mode().Perm())
	}
}
