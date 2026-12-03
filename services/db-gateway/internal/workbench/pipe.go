// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Pipe is an in-memory listener: the workbench's clients dial it, and a
// protocol server serves it as it serves its TCP listener. Nothing of the
// workbench's connections leaves the process.
type Pipe struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// NewPipe is an open Pipe.
func NewPipe() *Pipe { return &Pipe{conns: make(chan net.Conn), done: make(chan struct{})} }

// Accept waits for the next connection.
func (p *Pipe) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}

// Close stops the listener; open connections go on.
func (p *Pipe) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

// Addr is the listener's address.
func (p *Pipe) Addr() net.Addr { return pipeAddr{} }

// DialContext opens a connection to the server serving the pipe. closed is
// closed when the server closes its end: the session ended there.
func (p *Pipe) DialContext(ctx context.Context) (net.Conn, <-chan struct{}, error) {
	c, end, err := p.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	return c, end.closed, nil
}

// dial is DialContext, giving the server's end.
func (p *Pipe) dial(ctx context.Context) (net.Conn, *serverEnd, error) {
	client, server := connPair()
	end := &serverEnd{Conn: server, closed: make(chan struct{})}
	select {
	case p.conns <- end:
		return client, end, nil
	case <-p.done:
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = server.Close()
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	return nil, nil, net.ErrClosed
}

// serverEnd is the server's end of a connection. The protocol servers
// report the client's address to the control plane, which decides a
// workbench connection from the address the console was used from (the
// ticket's), not from this one.
type serverEnd struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
	// grant is the grant the protocol server gave the connection.
	grant atomic.Pointer[dbcore.Grant]
}

// NoteGrant keeps the first grant given to the connection (ADR-0093).
func (c *serverEnd) NoteGrant(g dbcore.Grant) {
	c.grant.CompareAndSwap(nil, &g)
}

func (c *serverEnd) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *serverEnd) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *serverEnd) LocalAddr() net.Addr  { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "workbench" }

// bufferSize is how much one side writes that the other has not read
// yet, before its writes wait. A server writes to an idle client (a
// termination notice, a TLS alert) without waiting for it to read, as
// over TCP; net.Pipe, unbuffered, would hold the server there.
const bufferSize = 1 << 20

// buffer is one direction of a connection.
type buffer struct {
	mu      sync.Mutex
	data    []byte
	closed  bool // no more writes: reads end once the data is read
	gone    bool // no more reads: writes fail
	changed chan struct{}
}

func newBuffer() *buffer { return &buffer{changed: make(chan struct{})} }

// signal wakes the waiting side; mu is held.
func (b *buffer) signal() {
	close(b.changed)
	b.changed = make(chan struct{})
}

func wait(ch <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		<-ch
		return nil
	}
	d := time.Until(deadline)
	if d <= 0 {
		return os.ErrDeadlineExceeded
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

func (b *buffer) read(p []byte, deadline func() time.Time) (int, error) {
	for {
		b.mu.Lock()
		switch {
		case len(b.data) > 0:
			n := copy(p, b.data)
			b.data = b.data[n:]
			if len(b.data) == 0 {
				b.data = nil
			}
			b.signal()
			b.mu.Unlock()
			return n, nil
		case b.closed:
			b.mu.Unlock()
			return 0, io.EOF
		case b.gone:
			b.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		ch := b.changed
		b.mu.Unlock()
		if err := wait(ch, deadline()); err != nil {
			return 0, err
		}
	}
}

func (b *buffer) write(p []byte, deadline func() time.Time) (int, error) {
	n := 0
	for {
		b.mu.Lock()
		if b.closed || b.gone {
			b.mu.Unlock()
			return n, io.ErrClosedPipe
		}
		if room := bufferSize - len(b.data); room > 0 {
			k := min(room, len(p)-n)
			b.data = append(b.data, p[n:n+k]...)
			n += k
			b.signal()
		}
		if n == len(p) {
			b.mu.Unlock()
			return n, nil
		}
		ch := b.changed
		b.mu.Unlock()
		if err := wait(ch, deadline()); err != nil {
			return n, err
		}
	}
}

// closeWrite ends the writes: the reader reads what is left, then EOF.
func (b *buffer) closeWrite() {
	b.mu.Lock()
	b.closed = true
	b.signal()
	b.mu.Unlock()
}

// closeRead ends the reads: what is left is dropped, writes fail.
func (b *buffer) closeRead() {
	b.mu.Lock()
	b.gone = true
	b.data = nil
	b.signal()
	b.mu.Unlock()
}

// conn is one end of an in-memory connection, with deadlines.
type conn struct {
	in, out *buffer
	mu      sync.Mutex
	rd, wd  time.Time
}

func connPair() (net.Conn, net.Conn) {
	a, b := newBuffer(), newBuffer()
	return &conn{in: a, out: b}, &conn{in: b, out: a}
}

func (c *conn) readDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rd
}

func (c *conn) writeDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wd
}

func (c *conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.in.read(p, c.readDeadline)
}

func (c *conn) Write(p []byte) (int, error) { return c.out.write(p, c.writeDeadline) }

func (c *conn) Close() error {
	c.out.closeWrite()
	c.in.closeRead()
	return nil
}

func (c *conn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *conn) RemoteAddr() net.Addr { return pipeAddr{} }

func (c *conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd, c.wd = t, t
	c.mu.Unlock()
	c.wake()
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.mu.Unlock()
	c.wake()
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	c.wake()
	return nil
}

// wake has waiting reads and writes look at their deadline again.
func (c *conn) wake() {
	for _, b := range []*buffer{c.in, c.out} {
		b.mu.Lock()
		b.signal()
		b.mu.Unlock()
	}
}
