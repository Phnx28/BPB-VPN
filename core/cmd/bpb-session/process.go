package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// process is one exit binary (Tor or Psiphon). It runs until stopped or until
// it exits by itself; an unexpected exit is reported through onExit.
type process struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	mu       sync.Mutex
	stopping bool
	done     chan struct{}
}

func startProcess(cmd *exec.Cmd, stdin io.WriteCloser, onExit func(string)) (*process, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd: cmd, stdin: stdin, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		stopping := p.stopping
		p.mu.Unlock()
		close(p.done)
		if stopping {
			return
		}
		msg := "stopped"
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				msg = fmt.Sprintf("exited with code %d", exit.ExitCode())
			} else {
				msg = err.Error()
			}
		}
		if onExit != nil {
			onExit(msg)
		}
	}()
	return p, nil
}

func (p *process) stop() {
	p.mu.Lock()
	first := !p.stopping
	p.stopping = true
	stdin := p.stdin
	p.mu.Unlock()

	if first {
		if stdin != nil {
			_ = stdin.Close()
		}
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
	}
	// Every caller waits for the process, so a start that follows a stop never
	// races an exit that is still dying.
	select {
	case <-p.done:
		return
	case <-time.After(2 * time.Second):
	}
	if first {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

// lineWriter appends complete lines to a callback. Both stdout and stderr can
// share it; os/exec waits for those copies before Wait returns.
type lineWriter struct {
	mu   sync.Mutex
	buf  []byte
	line func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	var lines []string
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
	w.mu.Unlock()
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		w.line(line)
	}
	return len(p), nil
}

// errorBox keeps the last error line an exit printed before its own log opened.
type errorBox struct {
	mu  sync.Mutex
	err string
}

func (b *errorBox) set(line string) {
	b.mu.Lock()
	b.err = line
	b.mu.Unlock()
}

func (b *errorBox) get() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}
