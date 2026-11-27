package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

const maxHelperLineBytes = 1 << 20

// helperFrame is the private NDJSON protocol between bpb-net (root) and
// bpb-session (the user).
type helperFrame struct {
	ID     int    `json:"id"`
	Method string `json:"method"`
	Args   any    `json:"args,omitempty"`
}

type helperReply struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type tunRequest struct {
	Dev string `json:"dev"`
	MTU int    `json:"mtu"`
	PID int    `json:"pid"`
}

type tunResult struct {
	OK         bool   `json:"ok"`
	IPv6       bool   `json:"ipv6"`
	DNSCapture string `json:"dnsCapture"`
	DNSWarning string `json:"dnsWarning"`
}

type helperClient struct {
	conn    *net.UnixConn
	writeMu sync.Mutex
	mu      sync.Mutex
	next    int
	pending map[int]chan helperResult
	done    chan struct{}
	once    sync.Once
}

type helperResult struct {
	result json.RawMessage
	fd     int
	err    error
}

// openHelper returns nil when the session was not started by bpb-net. Proxy
// mode runs that way; VPN mode needs the helper.
func openHelper() (*helperClient, error) {
	fdText := os.Getenv("BPB_NET_FD")
	if fdText == "" {
		return nil, nil
	}
	fd, err := strconv.Atoi(fdText)
	if err != nil || fd != 3 {
		return nil, fmt.Errorf("invalid BPB_NET_FD %q", fdText)
	}
	f := os.NewFile(uintptr(fd), "bpb-net")
	if f == nil {
		return nil, errors.New("the BPB helper channel is not available")
	}
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("BPB helper channel: %w", err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errors.New("BPB helper channel is not a Unix socket")
	}
	return newHelperClient(unixConn), nil
}

func newHelperClient(conn *net.UnixConn) *helperClient {
	c := &helperClient{
		conn:    conn,
		pending: make(map[int]chan helperResult),
		done:    make(chan struct{}),
	}
	go c.read()
	return c
}

func (c *helperClient) read() {
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(16))
	var lineBuf []byte
	var lineFDs []int
	closeFDs := func(fds []int) {
		for _, fd := range fds {
			closeFdIfOpen(fd)
		}
	}
	for {
		n, oobn, flags, _, err := c.conn.ReadMsgUnix(buf, oob)
		var chunkFDs []int
		if oobn > 0 {
			msgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
			if parseErr != nil {
				closeFDs(lineFDs)
				c.closeAll(fmt.Errorf("the BPB helper sent invalid control data: %w", parseErr))
				return
			}
			for i := range msgs {
				rights, rightsErr := unix.ParseUnixRights(&msgs[i])
				if rightsErr != nil {
					closeFDs(chunkFDs)
					closeFDs(lineFDs)
					c.closeAll(fmt.Errorf("the BPB helper sent invalid descriptor data: %w", rightsErr))
					return
				}
				chunkFDs = append(chunkFDs, rights...)
			}
		}
		if flags&unix.MSG_CTRUNC != 0 {
			closeFDs(chunkFDs)
			closeFDs(lineFDs)
			c.closeAll(errors.New("the BPB helper control message was truncated"))
			return
		}
		if n == 0 && len(chunkFDs) > 0 {
			closeFDs(chunkFDs)
			closeFDs(lineFDs)
			c.closeAll(errors.New("the BPB helper sent misframed descriptor data"))
			return
		}
		if n > 0 {
			lineBuf = append(lineBuf, buf[:n]...)
			for {
				idx := bytes.IndexByte(lineBuf, '\n')
				if idx < 0 {
					break
				}
				var fds []int
				if len(lineFDs) > 0 {
					fds = lineFDs
					lineFDs = nil
				}
				// Linux stops recvmsg at the ancillary-bearing skb, so chunkFDs belong to the last byte of this read.
				if idx == len(lineBuf)-1 && len(chunkFDs) > 0 {
					fds = append(fds, chunkFDs...)
					chunkFDs = nil
				}
				if idx > maxHelperLineBytes {
					closeFDs(fds)
					closeFDs(chunkFDs)
					closeFDs(lineFDs)
					c.closeAll(errors.New("the BPB helper sent an oversized reply"))
					return
				}
				rawLine := bytes.TrimSpace(lineBuf[:idx])
				lineBuf = lineBuf[idx+1:]
				if len(rawLine) == 0 {
					closeFDs(fds)
					continue
				}
				if len(fds) > 1 {
					closeFDs(fds)
					closeFDs(chunkFDs)
					closeFDs(lineFDs)
					c.closeAll(errors.New("the BPB helper sent multiple descriptors for one reply"))
					return
				}
				var r helperReply
				if unmarshalErr := json.Unmarshal(rawLine, &r); unmarshalErr != nil {
					closeFDs(fds)
					closeFDs(chunkFDs)
					closeFDs(lineFDs)
					c.closeAll(errors.New("the BPB helper sent an invalid reply"))
					return
				}
				c.dispatchReply(r, fds)
			}
			if len(chunkFDs) > 0 {
				lineFDs = append(lineFDs, chunkFDs...)
				chunkFDs = nil
			}
			if len(lineFDs) > 1 {
				closeFDs(lineFDs)
				c.closeAll(errors.New("the BPB helper sent multiple descriptors for one reply"))
				return
			}
			if len(lineBuf) > maxHelperLineBytes {
				closeFDs(lineFDs)
				c.closeAll(errors.New("the BPB helper sent an oversized reply"))
				return
			}
			if len(lineBuf) == 0 {
				lineBuf = nil
			} else if cap(lineBuf) > 128*1024 && len(lineBuf) <= 64*1024 {
				lineBuf = append([]byte(nil), lineBuf...)
			}
		}
		if err != nil {
			closeFDs(lineFDs)
			c.closeAll(err)
			return
		}
	}
}

func (c *helperClient) dispatchReply(r helperReply, fds []int) {
	fd := -1
	if len(fds) > 0 {
		fd = fds[0]
		for _, extra := range fds[1:] {
			closeFdIfOpen(extra)
		}
	}
	c.mu.Lock()
	ch, ok := c.pending[r.ID]
	if ok {
		delete(c.pending, r.ID)
	}
	c.mu.Unlock()
	if !ok {
		closeFdIfOpen(fd)
		return
	}
	if r.Error != "" {
		closeFdIfOpen(fd)
		ch <- helperResult{fd: -1, err: errors.New(r.Error)}
		return
	}
	ch <- helperResult{result: r.Result, fd: fd}
}

func (c *helperClient) closeAll(cause error) {
	c.once.Do(func() {
		c.mu.Lock()
		for id, ch := range c.pending {
			ch <- helperResult{fd: -1, err: cause}
			delete(c.pending, id)
		}
		close(c.done)
		c.mu.Unlock()
		_ = c.conn.Close()
	})
}

func (c *helperClient) call(ctx context.Context, method string, args any) (json.RawMessage, int, error) {
	c.writeMu.Lock()
	if err := ctx.Err(); err != nil {
		c.writeMu.Unlock()
		return nil, -1, err
	}
	c.mu.Lock()
	if c.isClosed() {
		c.mu.Unlock()
		c.writeMu.Unlock()
		return nil, -1, errors.New("the BPB helper stopped")
	}
	c.next++
	id := c.next
	ch := make(chan helperResult, 1)
	c.pending[id] = ch
	c.mu.Unlock()

	line, err := json.Marshal(helperFrame{ID: id, Method: method, Args: args})
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		c.writeMu.Unlock()
		return nil, -1, fmt.Errorf("BPB helper encode: %w", err)
	}
	_, err = c.conn.Write(append(line, '\n'))
	if err != nil {
		c.mu.Lock()
		_, stillPending := c.pending[id]
		if stillPending {
			delete(c.pending, id)
		}
		c.mu.Unlock()
		c.writeMu.Unlock()
		if !stillPending {
			r := <-ch
			closeFdIfOpen(r.fd)
		}
		return nil, -1, fmt.Errorf("BPB helper: %w", err)
	}
	c.writeMu.Unlock()

	select {
	case r := <-ch:
		return r.result, r.fd, r.err
	case <-ctx.Done():
		c.mu.Lock()
		_, stillPending := c.pending[id]
		if stillPending {
			delete(c.pending, id)
		}
		c.mu.Unlock()
		if !stillPending {
			r := <-ch
			closeFdIfOpen(r.fd)
		}
		return nil, -1, ctx.Err()
	case <-c.done:
		c.mu.Lock()
		_, stillPending := c.pending[id]
		if stillPending {
			delete(c.pending, id)
		}
		c.mu.Unlock()
		if !stillPending {
			r := <-ch
			closeFdIfOpen(r.fd)
			if r.err != nil {
				return nil, -1, r.err
			}
		}
		return nil, -1, errors.New("the BPB helper stopped")
	}
}

func (c *helperClient) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *helperClient) requestTun(ctx context.Context, req tunRequest) (int, tunResult, error) {
	var out tunResult
	raw, fd, err := c.call(ctx, "tun", req)
	if err != nil {
		return -1, out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		closeFdIfOpen(fd)
		return -1, out, fmt.Errorf("BPB helper reply: %w", err)
	}
	if !out.OK || fd < 3 {
		closeFdIfOpen(fd)
		return -1, out, errors.New("the BPB helper did not return a TUN device")
	}
	return fd, out, nil
}

func (c *helperClient) down(ctx context.Context) error {
	_, fd, err := c.call(ctx, "down", struct{}{})
	closeFdIfOpen(fd)
	return err
}

func (c *helperClient) Close() {
	if c == nil {
		return
	}
	c.closeAll(errors.New("the BPB helper channel closed"))
	_ = c.conn.Close()
}

// closeFdIfOpen closes a passed descriptor without ever touching stdio (0..2).
func closeFdIfOpen(fd int) {
	if fd >= 3 {
		_ = unix.Close(fd)
	}
}
