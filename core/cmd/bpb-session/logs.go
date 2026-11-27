package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	logXray    = "xray"
	logTor     = "tor"
	logPsiphon = "psiphon"
)

var allLogs = []string{logXray, logTor, logPsiphon}

// logs keeps the three files the app's log page shows, in the data directory.
// Xray writes its own; Tor writes its torrc log; Psiphon's output is copied.
type logs struct {
	dir string
	mu  sync.Mutex
}

func newLogs(dir string) *logs { return &logs{dir: dir} }

func (l *logs) path(name string) string {
	if !validLog(name) {
		name = logXray
	}
	return filepath.Join(l.dir, name+".log")
}

func validLog(name string) bool {
	for _, n := range allLogs {
		if n == name {
			return true
		}
	}
	return false
}

func (l *logs) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, name := range allLogs {
		_ = os.WriteFile(l.path(name), nil, 0o600)
	}
}

func (l *logs) append(name, message string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := time.Now().UTC().Format("2006/01/02 15:04:05.000000") + " [App] " + message + "\n"
	f, err := os.OpenFile(l.path(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func (l *logs) appendRaw(name, line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

func (l *logs) sizes() map[string]int64 {
	out := make(map[string]int64, len(allLogs))
	for _, name := range allLogs {
		if fi, err := os.Stat(l.path(name)); err == nil {
			out[name] = fi.Size()
		} else {
			out[name] = 0
		}
	}
	return out
}

// tail returns the last max bytes, starting at a whole line.
func (l *logs) tail(name string, max int64) string {
	f, err := os.Open(l.path(name))
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	size := fi.Size()
	start := size - max
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, size-start))
	if err != nil {
		return ""
	}
	text := string(b)
	if start > 0 {
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	return text
}

func (l *logs) openAppend(name string) (*os.File, error) {
	if !validLog(name) {
		return nil, fmt.Errorf("unknown log %q", name)
	}
	return os.OpenFile(l.path(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func sortedLogNames() []string {
	out := append([]string(nil), allLogs...)
	sort.Strings(out)
	return out
}
