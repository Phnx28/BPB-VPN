package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	toConn := func(fd int, name string) *net.UnixConn {
		f := os.NewFile(uintptr(fd), name)
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	a := toConn(fds[0], "client")
	b := toConn(fds[1], "peer")
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return a, b
}

func TestHelperClientStreamFramingSplitAndCoalesced(t *testing.T) {
	clientConn, peerConn := testSocketPair(t)
	client := newHelperClient(clientConn)
	defer client.Close()

	// Pipe FD to verify SCM_RIGHTS passes intact even when the JSON reply is split across reads.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()

	go func() {
		buf := make([]byte, 4096)
		var pending []byte
		readReq := func() helperFrame {
			for {
				for i, b := range pending {
					if b == '\n' {
						var f helperFrame
						_ = json.Unmarshal(pending[:i], &f)
						pending = pending[i+1:]
						return f
					}
				}
				n, err := peerConn.Read(buf)
				if err != nil {
					return helperFrame{}
				}
				pending = append(pending, buf[:n]...)
			}
		}

		// 1. Tun request: send JSON split across two writes, FD attached to first chunk.
		f1 := readReq()
		part1 := []byte(`{"id":` + itoa(f1.ID) + `,"result":{"ok":true,`)
		part2 := []byte(`"dnsCapture":"systemd-resolved"}}` + "\n")
		_, _, _ = peerConn.WriteMsgUnix(part1, unix.UnixRights(int(pw.Fd())), nil)
		time.Sleep(15 * time.Millisecond)
		_, _ = peerConn.Write(part2)

		// 2. Two down requests: coalesce both JSON lines into a single Write.
		f2 := readReq()
		f3 := readReq()
		coalesced := []byte(
			`{"id":` + itoa(f2.ID) + `,"result":{"ok":true}}` + "\n" +
				`{"id":` + itoa(f3.ID) + `,"result":{"ok":true}}` + "\n",
		)
		_, _ = peerConn.Write(coalesced)
	}()

	fd, res, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
	if err != nil {
		t.Fatalf("requestTun: %v", err)
	}
	if !res.OK || res.DNSCapture != "systemd-resolved" {
		closeFdIfOpen(fd)
		t.Fatalf("unexpected tunResult: %+v", res)
	}
	passed := os.NewFile(uintptr(fd), "passed")
	defer passed.Close()
	if _, err := passed.Write([]byte("ok")); err != nil {
		t.Fatalf("write to passed fd: %v", err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(pr, got); err != nil || string(got) != "ok" {
		t.Fatalf("pipe read = %q, %v", got, err)
	}

	errCh := make(chan error, 2)
	for range 2 {
		go func() { errCh <- client.down(context.Background()) }()
	}
	for range 2 {
		if err := <-errCh; err != nil {
			t.Fatalf("coalesced down failed: %v", err)
		}
	}
}

func TestHelperClientCancelledCallClosesLateFD(t *testing.T) {
	clientConn, peerConn := testSocketPair(t)
	client := newHelperClient(clientConn)
	defer client.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	reqSeen := make(chan int, 1)
	go func() {
		buf := make([]byte, 4096)
		n, err := peerConn.Read(buf)
		if err != nil {
			return
		}
		var f helperFrame
		_ = json.Unmarshal(buf[:n-1], &f)
		reqSeen <- f.ID
		// Wait until caller cancels ctx, then send the late FD reply.
		time.Sleep(40 * time.Millisecond)
		msg := []byte(`{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n")
		_, _, _ = peerConn.WriteMsgUnix(msg, unix.UnixRights(int(pw.Fd())), nil)
		_ = pw.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-reqSeen
		cancel()
	}()

	fd, _, err := client.requestTun(ctx, tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
	if !errors.Is(err, context.Canceled) || fd != -1 {
		t.Fatalf("requestTun = (%d, %v), want (-1, context.Canceled)", fd, err)
	}

	// Because helperClient must close the late FD (and peer closed its copy), pr must reach EOF promptly.
	done := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(pr)
		done <- rerr
	}()
	select {
	case rerr := <-done:
		if rerr != nil {
			t.Fatalf("pipe read err = %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late passed FD was leaked instead of closed on cancelled call")
	}
}

func TestHelperClientCancelledBeforeWriteDoesNotSend(t *testing.T) {
	clientConn, peerConn := testSocketPair(t)
	client := newHelperClient(clientConn)
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := client.down(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("down = %v, want context.Canceled", err)
	}
	_ = peerConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buf := make([]byte, 64)
	if n, err := peerConn.Read(buf); err == nil || n > 0 {
		t.Fatalf("cancelled call wrote %q to helper socket", buf[:n])
	}
}

func TestHelperClientCoalescedPlainReplyBeforeFDReply(t *testing.T) {
	clientConn, peerConn := testSocketPair(t)
	client := newHelperClient(clientConn)
	defer client.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		defer pw.Close()
		buf := make([]byte, 4096)
		var pending []byte
		readReq := func() helperFrame {
			for {
				for i, b := range pending {
					if b == '\n' {
						var f helperFrame
						_ = json.Unmarshal(pending[:i], &f)
						pending = pending[i+1:]
						return f
					}
				}
				n, err := peerConn.Read(buf)
				if err != nil {
					return helperFrame{}
				}
				pending = append(pending, buf[:n]...)
			}
		}

		f1 := readReq()
		f2 := readReq()
		// Coalesce a plain reply (f1) and an FD-bearing reply (f2) into one recvmsg,
		// matching Linux AF_UNIX SOCK_STREAM coalescing before the SCM_RIGHTS barrier.
		coalesced := []byte(
			`{"id":` + itoa(f1.ID) + `,"result":{"ok":true}}` + "\n" +
				`{"id":` + itoa(f2.ID) + `,"result":{"ok":true,"dnsCapture":"systemd-resolved"}}` + "\n",
		)
		_, _, _ = peerConn.WriteMsgUnix(coalesced, unix.UnixRights(int(pw.Fd())), nil)
	}()

	downErr := make(chan error, 1)
	go func() { downErr <- client.down(context.Background()) }()

	// Ensure request 1 (down) is sent before request 2 (tun) so peer sees both in order.
	time.Sleep(10 * time.Millisecond)

	fd, res, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
	if err != nil {
		t.Fatalf("requestTun: %v", err)
	}
	if err := <-downErr; err != nil {
		closeFdIfOpen(fd)
		t.Fatalf("down: %v", err)
	}
	<-peerDone
	if !res.OK || res.DNSCapture != "systemd-resolved" {
		closeFdIfOpen(fd)
		t.Fatalf("unexpected tunResult: %+v", res)
	}
	passed := os.NewFile(uintptr(fd), "passed")
	defer passed.Close()
	if _, err := passed.Write([]byte("ok")); err != nil {
		t.Fatalf("write to passed fd: %v", err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(pr, got); err != nil || string(got) != "ok" {
		t.Fatalf("pipe read = %q, %v", got, err)
	}
}

func TestHelperClientCandidateContractCoalescedAndLargePayload(t *testing.T) {
	clientConn, peerConn := testSocketPair(t)
	client := newHelperClient(clientConn)
	defer client.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	padding := strings.Repeat("a", 96*1024)
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		defer pw.Close()
		buf := make([]byte, 4096)
		var pending []byte
		readReq := func() helperFrame {
			for {
				for i, b := range pending {
					if b == '\n' {
						var f helperFrame
						_ = json.Unmarshal(pending[:i], &f)
						pending = pending[i+1:]
						return f
					}
				}
				n, err := peerConn.Read(buf)
				if err != nil {
					return helperFrame{}
				}
				pending = append(pending, buf[:n]...)
			}
		}

		f1 := readReq()
		f2 := readReq()
		f3 := readReq()

		// Candidate helper contract: plain reply, JSON payload without newline,
		// then WriteMsgUnix of just the final newline with SCM_RIGHTS, followed
		// by another plain reply.
		_, _ = peerConn.Write([]byte(`{"id":` + itoa(f1.ID) + `,"result":{"ok":true}}` + "\n"))
		_, _ = peerConn.Write([]byte(`{"id":` + itoa(f2.ID) + `,"result":{"ok":true,"dnsCapture":"systemd-resolved","dnsWarning":"` + padding + `"}}`))
		_, _, _ = peerConn.WriteMsgUnix([]byte{'\n'}, unix.UnixRights(int(pw.Fd())), nil)
		_, _ = peerConn.Write([]byte(`{"id":` + itoa(f3.ID) + `,"result":{"ok":true}}` + "\n"))
	}()

	down1Err := make(chan error, 1)
	go func() { down1Err <- client.down(context.Background()) }()
	time.Sleep(10 * time.Millisecond)

	fdCh := make(chan struct {
		fd  int
		res tunResult
		err error
	}, 1)
	go func() {
		fd, res, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		fdCh <- struct {
			fd  int
			res tunResult
			err error
		}{fd, res, err}
	}()
	time.Sleep(10 * time.Millisecond)

	if err := client.down(context.Background()); err != nil {
		t.Fatalf("trailing down: %v", err)
	}
	if err := <-down1Err; err != nil {
		t.Fatalf("leading down: %v", err)
	}
	gotTun := <-fdCh
	if gotTun.err != nil {
		t.Fatalf("requestTun: %v", gotTun.err)
	}
	<-peerDone
	if !gotTun.res.OK || gotTun.res.DNSCapture != "systemd-resolved" || gotTun.res.DNSWarning != padding {
		closeFdIfOpen(gotTun.fd)
		t.Fatalf("unexpected tunResult: ok=%v dns=%q len=%d", gotTun.res.OK, gotTun.res.DNSCapture, len(gotTun.res.DNSWarning))
	}
	passed := os.NewFile(uintptr(gotTun.fd), "passed")
	if _, err := passed.Write([]byte("ok")); err != nil {
		_ = passed.Close()
		t.Fatalf("write to passed fd: %v", err)
	}
	_ = passed.Close()
	got := make([]byte, 2)
	if _, err := io.ReadFull(pr, got); err != nil || string(got) != "ok" {
		t.Fatalf("pipe read = %q, %v", got, err)
	}
	assertPipeEOF(t, pr, "passed fd was not closed after test")
}

func TestHelperClientMisframedControlAndBoundedLines(t *testing.T) {
	t.Run("empty-line-with-fd", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw.Close()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			payload := []byte(`{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n\n")
			_, _, _ = peerConn.WriteMsgUnix(payload, unix.UnixRights(int(pw.Fd())), nil)
		}()

		if err := client.down(context.Background()); err != nil {
			t.Fatalf("down: %v", err)
		}
		<-peerDone
		assertPipeEOF(t, pr, "FD attached to empty line was leaked")
	})

	t.Run("multiple-fds-on-one-line", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr1, pw1, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr1.Close()
		pr2, pw2, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr2.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw1.Close()
			defer pw2.Close()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			msg := []byte(`{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n")
			_, _, _ = peerConn.WriteMsgUnix(msg, unix.UnixRights(int(pw1.Fd()), int(pw2.Fd())), nil)
		}()

		fd, _, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		if err == nil || fd != -1 {
			closeFdIfOpen(fd)
			t.Fatalf("requestTun = (%d, %v), want error and fd=-1", fd, err)
		}
		<-peerDone
		assertPipeEOF(t, pr1, "first FD of multi-FD reply was leaked")
		assertPipeEOF(t, pr2, "second FD of multi-FD reply was leaked")
	})

	t.Run("invalid-json-before-fd-reply", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw.Close()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			msg := []byte("not-json\n" + `{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n")
			_, _, _ = peerConn.WriteMsgUnix(msg, unix.UnixRights(int(pw.Fd())), nil)
		}()

		fd, _, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		if err == nil || fd != -1 {
			closeFdIfOpen(fd)
			t.Fatalf("requestTun = (%d, %v), want error and fd=-1", fd, err)
		}
		<-peerDone
		assertPipeEOF(t, pr, "FD after invalid JSON line was leaked")
	})

	t.Run("down-unexpected-fd-closed", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw.Close()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			msg := []byte(`{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n")
			_, _, _ = peerConn.WriteMsgUnix(msg, unix.UnixRights(int(pw.Fd())), nil)
		}()

		if err := client.down(context.Background()); err != nil {
			t.Fatalf("down: %v", err)
		}
		<-peerDone
		assertPipeEOF(t, pr, "unexpected FD on down reply was leaked")
	})

	t.Run("oversized-line-with-newline-and-fd", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw.Close()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			oversized := bytes.Repeat([]byte("x"), maxHelperLineBytes+64)
			prefix := []byte(`{"id":` + itoa(f.ID) + `,"result":{"dnsWarning":"`)
			suffix := []byte(`"}}`)
			_, _ = peerConn.Write(prefix)
			_, _ = peerConn.Write(oversized)
			_, _ = peerConn.Write(suffix)
			_, _, _ = peerConn.WriteMsgUnix([]byte{'\n'}, unix.UnixRights(int(pw.Fd())), nil)
		}()

		fd, _, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		if err == nil || !strings.Contains(err.Error(), "oversized") || fd != -1 {
			closeFdIfOpen(fd)
			t.Fatalf("requestTun = (%d, %v), want oversized error and fd=-1", fd, err)
		}
		<-peerDone
		assertPipeEOF(t, pr, "FD on oversized completed line was leaked")
	})

	t.Run("oversized-incomplete-line-with-fd", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer pw.Close()
			buf := make([]byte, 4096)
			_, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			_, _, _ = peerConn.WriteMsgUnix([]byte("{"), unix.UnixRights(int(pw.Fd())), nil)
			oversized := bytes.Repeat([]byte("y"), maxHelperLineBytes+64)
			_, _ = peerConn.Write(oversized)
		}()

		fd, _, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		if err == nil || !strings.Contains(err.Error(), "oversized") || fd != -1 {
			closeFdIfOpen(fd)
			t.Fatalf("requestTun = (%d, %v), want oversized error and fd=-1", fd, err)
		}
		<-peerDone
		assertPipeEOF(t, pr, "FD on oversized incomplete line was leaked")
	})

	t.Run("truncated-control-msg", func(t *testing.T) {
		clientConn, peerConn := testSocketPair(t)
		client := newHelperClient(clientConn)
		defer client.Close()

		const fdCount = 8
		prs := make([]*os.File, fdCount)
		pws := make([]*os.File, fdCount)
		rawFDs := make([]int, fdCount)
		for i := range fdCount {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pr.Close()
			prs[i] = pr
			pws[i] = pw
			rawFDs[i] = int(pw.Fd())
		}

		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			defer func() {
				for _, pw := range pws {
					_ = pw.Close()
				}
			}()
			buf := make([]byte, 4096)
			n, err := peerConn.Read(buf)
			if err != nil {
				return
			}
			var f helperFrame
			_ = json.Unmarshal(bytes.TrimSpace(buf[:n]), &f)
			msg := []byte(`{"id":` + itoa(f.ID) + `,"result":{"ok":true}}` + "\n")
			_, _, _ = peerConn.WriteMsgUnix(msg, unix.UnixRights(rawFDs...), nil)
		}()

		fd, _, err := client.requestTun(context.Background(), tunRequest{Dev: "xray0", MTU: 1500, PID: 123})
		if err == nil || !strings.Contains(err.Error(), "truncated") || fd != -1 {
			closeFdIfOpen(fd)
			t.Fatalf("requestTun = (%d, %v), want truncated control error and fd=-1", fd, err)
		}
		<-peerDone
		for i, pr := range prs {
			assertPipeEOF(t, pr, "FD "+itoa(i)+" from truncated cmsg was leaked")
		}
	})
}

func assertPipeEOF(t *testing.T, pr *os.File, msg string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(pr)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s (read err: %v)", msg, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
