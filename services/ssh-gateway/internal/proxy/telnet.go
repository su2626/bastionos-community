// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Telnet targets (ADR-0074). The gateway reaches a device that offers
// Telnet only, signs in on it with the account's password, and then
// presents it as an SSH connection with a single session channel: the
// user's SSH client or web terminal, the recording, the command policies,
// live views and termination work as for SSH. Nothing but a shell runs:
// no command, no SFTP, no forwarding.

// ProtocolTelnet is the protocol of a grant that reaches its target by
// Telnet.
const ProtocolTelnet = "telnet"

// Telnet commands and options (RFC 854, 855, 857, 858, 1073, 1091).
const (
	tnSE   = 240
	tnBRK  = 243
	tnIP   = 244
	tnSB   = 250
	tnWILL = 251
	tnWONT = 252
	tnDO   = 253
	tnDONT = 254
	tnIAC  = 255

	optBinary = 0
	optEcho   = 1
	optSGA    = 3
	optTType  = 24
	optNAWS   = 31
)

var (
	errTelnetCredential = errors.New("telnet signs in with a password only")
	errTelnetLogin      = errors.New("telnet sign-in refused by the target")
	errTelnetPrompt     = errors.New("telnet target showed no sign-in prompt")
	errTelnetChannel    = errors.New("a telnet target has one session")
)

// Prompts of the sign-in, read at the end of what the device last sent.
var (
	telnetUserPrompt = regexp.MustCompile(`(?i)(login|user ?name|user)\s*:\s*$`)
	telnetPassPrompt = regexp.MustCompile(`(?i)pass(word|code)?\s*:\s*$`)
	telnetFailure    = regexp.MustCompile(`(?i)(incorrect|invalid|failed|failure|denied|bad password|authentication error|login timed out)`)
	telnetShell      = regexp.MustCompile(`[$#>%\]]\s*$`)
)

// telnetTiming bounds the sign-in: the whole of it, and the quiet after
// the password that is taken as success when no prompt was recognized.
type telnetTiming struct {
	signIn, settle time.Duration
}

func (s *Server) telnetTiming() telnetTiming {
	t := telnetTiming{signIn: 30 * time.Second, settle: 3 * time.Second}
	if s.TelnetSignIn > 0 {
		t.signIn = s.TelnetSignIn
	}
	if s.TelnetSettle > 0 {
		t.settle = s.TelnetSettle
	}
	return t
}

// connectTelnet unwraps the account's password, opens the TCP connection
// to the target (directly, through the zone's connector or its jump
// host), and signs in.
func (s *Server) connectTelnet(ctx context.Context, g Grant) (*telnetClient, error) {
	if g.CredentialType != "password" {
		return nil, errTelnetCredential
	}
	pw, err := s.unwrapPassword(ctx, g.Credential, credentialPath(g))
	if err != nil {
		return nil, err
	}
	nc, jc, err := s.dialTarget(ctx, g)
	if err != nil {
		return nil, err
	}
	t := newTelnetClient(nc, jc)
	stop := context.AfterFunc(ctx, func() { _ = t.Close() })
	defer stop()
	if err := t.signIn(g.Username, pw, s.telnetTiming()); err != nil {
		_ = t.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return t, nil
}

// shellConn is what a shell is opened on: an SSH connection to the
// target, or a Telnet one.
type shellConn interface {
	OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error)
	Close() error
	Wait() error
}

// telnetClient is a signed-in Telnet connection.
type telnetClient struct {
	nc net.Conn
	jc *ssh.Client // the zone's jump host, nil without one

	dec telnetDecoder
	buf []byte

	wmu sync.Mutex // writes to nc

	mu      sync.Mutex
	term    string
	cols    uint32
	rows    uint32
	naws    bool           // the target asked for the window size
	ch      *telnetChannel // the open session, nil between sessions
	used    bool           // a shell ran: the connection ends with it
	pending []byte         // shown to the user first: what followed the password

	in        chan chunk // what pump read
	done      chan struct{}
	closeOnce sync.Once
}

func newTelnetClient(nc net.Conn, jc *ssh.Client) *telnetClient {
	t := &telnetClient{nc: nc, jc: jc, term: "xterm-256color", cols: defaultCols, rows: defaultRows,
		buf: make([]byte, 32*1024), in: make(chan chunk), done: make(chan struct{})}
	t.dec.c = t
	go t.pump()
	return t
}

// Close ends the connection, and the jump host's.
func (t *telnetClient) Close() error {
	t.closeOnce.Do(func() {
		_ = t.nc.Close()
		if t.jc != nil {
			_ = t.jc.Close()
		}
		close(t.done)
		t.mu.Lock()
		ch := t.ch
		t.mu.Unlock()
		if ch != nil {
			ch.end()
		}
	})
	return nil
}

// Wait returns once the connection is closed.
func (t *telnetClient) Wait() error {
	<-t.done
	return nil
}

// read returns the next data the target sent, its Telnet commands
// answered and removed.
func (t *telnetClient) read() ([]byte, error) {
	for {
		n, err := t.nc.Read(t.buf)
		data := t.dec.feed(t.buf[:n])
		if len(data) > 0 {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// send writes raw bytes: commands, or data already escaped.
func (t *telnetClient) send(p []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.nc.Write(p)
	return err
}

// escape doubles IAC and sends a lone carriage return as CR NUL
// (RFC 854), as a terminal's Enter key is.
func escape(p []byte) []byte {
	out := make([]byte, 0, len(p)+8)
	for i, b := range p {
		switch {
		case b == tnIAC:
			out = append(out, tnIAC, tnIAC)
		case b == '\r' && (i+1 == len(p) || p[i+1] != '\n'):
			out = append(out, '\r', 0)
		default:
			out = append(out, b)
		}
	}
	return out
}

// signIn answers the device's prompts with the account's name and
// password. It fails on a refusal, when the device asks again, or when no
// prompt comes in time. What the device sends after the password is kept
// for the user.
func (t *telnetClient) signIn(user, password string, timing telnetTiming) error {
	// Timers, not read deadlines: a connection through a jump host or a
	// site connector is an SSH channel, which has none.
	deadline := time.NewTimer(timing.signIn)
	defer deadline.Stop()
	var quiet <-chan time.Time
	var seen []byte
	sentUser, sentPassword := false, false
	for {
		var c chunk
		select {
		case c = <-t.in:
		case <-deadline.C:
			if sentPassword {
				return t.settled()
			}
			return errTelnetPrompt
		case <-quiet:
			return t.settled()
		case <-t.done:
			return net.ErrClosed
		}
		if c.err != nil {
			return fmt.Errorf("telnet: %w", c.err)
		}
		seen = append(seen, c.data...)
		if len(seen) > 64*1024 {
			seen = seen[len(seen)-64*1024:]
		}
		tail := lastLine(seen)
		switch {
		case sentPassword:
			if len(t.pending) < 64*1024 {
				t.pending = append(t.pending, c.data...)
			}
			// Asked again: refused. A shell prompt: signed in, whatever
			// the banner says (such as a count of failed attempts).
			if telnetUserPrompt.Match(tail) || telnetPassPrompt.Match(tail) {
				return errTelnetLogin
			}
			if telnetShell.Match(tail) {
				return nil
			}
			// Success once the device stays quiet.
			quiet = time.After(timing.settle)
		case telnetPassPrompt.Match(tail):
			if err := t.send(escape([]byte(password + "\r"))); err != nil {
				return err
			}
			sentPassword, seen = true, nil
			quiet = time.After(timing.settle)
		case telnetUserPrompt.Match(tail):
			if sentUser {
				return errTelnetLogin
			}
			if err := t.send(escape([]byte(user + "\r"))); err != nil {
				return err
			}
			sentUser, seen = true, nil
		}
	}
}

// settled ends a sign-in quiet after the password without a prompt
// recognized: signed in, unless the device said otherwise.
func (t *telnetClient) settled() error {
	if telnetFailure.Match(t.pending) {
		return errTelnetLogin
	}
	return nil
}

// chunk is what the device sent next, or why nothing more comes.
type chunk struct {
	data []byte
	err  error
}

// pump reads the device until the connection ends: the sign-in, then the
// shell, take what it read from t.in.
func (t *telnetClient) pump() {
	for {
		data, err := t.read()
		select {
		case t.in <- chunk{data: data, err: err}:
		case <-t.done:
			return
		}
		if err != nil {
			return
		}
	}
}

// OpenChannel opens the session of the connection: one at a time. A
// session that ends without having started the shell leaves the
// connection to the next one; the end of the shell ends the connection.
func (t *telnetClient) OpenChannel(name string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if name != "session" || t.ch != nil || t.used {
		return nil, nil, errTelnetChannel
	}
	select {
	case <-t.done:
		return nil, nil, io.EOF
	default:
	}
	ch := &telnetChannel{c: t, done: make(chan struct{}), reqs: make(chan *ssh.Request)}
	ch.stderr = &closedStream{done: ch.done}
	t.ch = ch
	return ch, ch.reqs, nil
}

// window sends the window size, when the target asked for it.
func (t *telnetClient) window(cols, rows uint32) error {
	t.mu.Lock()
	t.cols, t.rows = cols, rows
	on := t.naws
	t.mu.Unlock()
	if !on {
		return nil
	}
	return t.send(nawsMessage(cols, rows))
}

func nawsMessage(cols, rows uint32) []byte {
	var size [4]byte
	binary.BigEndian.PutUint16(size[0:], uint16(min(cols, 0xffff)))
	binary.BigEndian.PutUint16(size[2:], uint16(min(rows, 0xffff)))
	out := []byte{tnIAC, tnSB, optNAWS}
	for _, b := range size {
		if b == tnIAC {
			out = append(out, tnIAC)
		}
		out = append(out, b)
	}
	return append(out, tnIAC, tnSE)
}

// telnetChannel is the session of a Telnet connection, as an SSH
// channel.
type telnetChannel struct {
	c       *telnetClient
	mu      sync.Mutex
	shell   bool
	stderr  *closedStream
	readErr error

	done    chan struct{}
	reqs    chan *ssh.Request // none come; closed at the end
	endOnce sync.Once
}

// end closes the session's streams.
func (ch *telnetChannel) end() {
	ch.endOnce.Do(func() {
		close(ch.done)
		close(ch.reqs)
	})
}

func (ch *telnetChannel) Read(p []byte) (int, error) {
	ch.mu.Lock()
	shell := ch.shell
	ch.mu.Unlock()
	if !shell {
		// The device's output belongs to the session of the shell.
		return 0, io.EOF
	}
	ch.c.mu.Lock()
	if len(ch.c.pending) > 0 {
		n := copy(p, ch.c.pending)
		ch.c.pending = ch.c.pending[n:]
		ch.c.mu.Unlock()
		return n, nil
	}
	ch.c.mu.Unlock()
	if ch.readErr != nil {
		return 0, ch.readErr
	}
	var data []byte
	select {
	case c := <-ch.c.in:
		if c.err != nil {
			_ = ch.c.Close()
			ch.readErr = io.EOF
			return 0, io.EOF
		}
		data = c.data
	case <-ch.c.done:
		ch.readErr = io.EOF
		return 0, io.EOF
	}
	n := copy(p, data)
	if n < len(data) {
		ch.c.mu.Lock()
		ch.c.pending = append(ch.c.pending, data[n:]...)
		ch.c.mu.Unlock()
	}
	return n, nil
}

func (ch *telnetChannel) Write(p []byte) (int, error) {
	if err := ch.c.send(escape(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close ends the session: the connection too once the shell started.
func (ch *telnetChannel) Close() error {
	ch.mu.Lock()
	shell := ch.shell
	ch.mu.Unlock()
	if shell {
		return ch.c.Close()
	}
	ch.c.mu.Lock()
	if ch.c.ch == ch {
		ch.c.ch = nil
	}
	ch.c.mu.Unlock()
	ch.end()
	return nil
}

// CloseWrite does nothing: Telnet has no end of input but the end of the
// connection.
func (ch *telnetChannel) CloseWrite() error { return nil }

func (ch *telnetChannel) Stderr() io.ReadWriter { return ch.stderr }

// SendRequest takes the terminal's requests: its type and size, its
// resizes, a break and the shell. A command or a subsystem is refused.
func (ch *telnetChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	switch name {
	case "pty-req":
		var p struct {
			Term          string
			Cols, Rows    uint32
			Width, Height uint32
			Modes         string
		}
		if ssh.Unmarshal(payload, &p) != nil {
			return false, nil
		}
		ch.c.mu.Lock()
		if p.Term != "" && len(p.Term) <= 40 {
			ch.c.term = p.Term
		}
		ch.c.mu.Unlock()
		return true, ch.c.window(clampDim(p.Cols, defaultCols), clampDim(p.Rows, defaultRows))
	case "window-change":
		var p struct{ Cols, Rows, Width, Height uint32 }
		if ssh.Unmarshal(payload, &p) != nil {
			return false, nil
		}
		return true, ch.c.window(clampDim(p.Cols, defaultCols), clampDim(p.Rows, defaultRows))
	case "shell":
		ch.mu.Lock()
		defer ch.mu.Unlock()
		if ch.shell {
			return false, nil
		}
		ch.shell = true
		ch.c.mu.Lock()
		ch.c.used = true
		ch.c.mu.Unlock()
		return true, nil
	case "break":
		return true, ch.c.send([]byte{tnIAC, tnBRK})
	case "signal":
		var p struct{ Signal string }
		if ssh.Unmarshal(payload, &p) == nil && p.Signal == "INT" {
			return true, ch.c.send([]byte{tnIAC, tnIP})
		}
		return false, nil
	case "keepalive@openssh.com":
		return true, nil
	}
	return false, nil
}

func clampDim(n, def uint32) uint32 {
	if n == 0 {
		return def
	}
	return min(n, 10000)
}

// closedStream is the standard error of a Telnet session: nothing comes
// on it, and it ends with the connection.
type closedStream struct{ done <-chan struct{} }

func (s *closedStream) Read([]byte) (int, error) {
	<-s.done
	return 0, io.EOF
}

func (s *closedStream) Write(p []byte) (int, error) { return len(p), nil }

// telnetDecoder separates the target's data from its Telnet commands,
// and answers the option negotiation: the gateway sends its terminal type
// and window size, lets the target echo and suppress go-ahead, and
// refuses every other option.
type telnetDecoder struct {
	c     *telnetClient
	state int
	verb  byte
	sb    []byte
	cr    bool
	// Options in force, so that a request is answered once (RFC 1143).
	local  map[byte]bool // ours: TTYPE, NAWS
	remote map[byte]bool // theirs: ECHO, SGA, BINARY
}

const (
	decData = iota
	decIAC
	decVerb
	decSB
	decSBIAC
)

func (d *telnetDecoder) feed(p []byte) []byte {
	if d.local == nil {
		d.local, d.remote = map[byte]bool{}, map[byte]bool{}
	}
	out := make([]byte, 0, len(p))
	for _, b := range p {
		switch d.state {
		case decData:
			switch {
			case b == tnIAC:
				d.state = decIAC
				continue
			case d.cr && b == 0:
				// CR NUL is a carriage return.
				d.cr = false
				continue
			}
			d.cr = b == '\r'
			out = append(out, b)
		case decIAC:
			switch b {
			case tnIAC:
				out = append(out, tnIAC)
				d.state = decData
			case tnWILL, tnWONT, tnDO, tnDONT:
				d.verb, d.state = b, decVerb
			case tnSB:
				d.sb, d.state = d.sb[:0], decSB
			default:
				d.state = decData
			}
		case decVerb:
			d.negotiate(d.verb, b)
			d.state = decData
		case decSB:
			if b == tnIAC {
				d.state = decSBIAC
				continue
			}
			if len(d.sb) < 256 {
				d.sb = append(d.sb, b)
			}
		case decSBIAC:
			switch b {
			case tnSE:
				d.subnegotiation()
				d.state = decData
			case tnIAC:
				if len(d.sb) < 256 {
					d.sb = append(d.sb, tnIAC)
				}
				d.state = decSB
			default:
				d.state = decData
			}
		}
	}
	return out
}

func (d *telnetDecoder) negotiate(verb, opt byte) {
	c := d.c
	switch verb {
	case tnDO:
		if opt != optTType && opt != optNAWS {
			_ = c.send([]byte{tnIAC, tnWONT, opt})
			return
		}
		if !d.local[opt] {
			d.local[opt] = true
			_ = c.send([]byte{tnIAC, tnWILL, opt})
		}
		if opt == optNAWS {
			c.mu.Lock()
			c.naws = true
			cols, rows := c.cols, c.rows
			c.mu.Unlock()
			_ = c.send(nawsMessage(cols, rows))
		}
	case tnDONT:
		if d.local[opt] {
			d.local[opt] = false
			_ = c.send([]byte{tnIAC, tnWONT, opt})
		}
		if opt == optNAWS {
			c.mu.Lock()
			c.naws = false
			c.mu.Unlock()
		}
	case tnWILL:
		if opt != optEcho && opt != optSGA && opt != optBinary {
			_ = c.send([]byte{tnIAC, tnDONT, opt})
			return
		}
		if !d.remote[opt] {
			d.remote[opt] = true
			_ = c.send([]byte{tnIAC, tnDO, opt})
		}
	case tnWONT:
		if d.remote[opt] {
			d.remote[opt] = false
			_ = c.send([]byte{tnIAC, tnDONT, opt})
		}
	}
}

// subnegotiation answers TTYPE SEND with the terminal's type.
func (d *telnetDecoder) subnegotiation() {
	if len(d.sb) == 2 && d.sb[0] == optTType && d.sb[1] == 1 && d.local[optTType] {
		d.c.mu.Lock()
		term := d.c.term
		d.c.mu.Unlock()
		msg := append([]byte{tnIAC, tnSB, optTType, 0}, term...)
		_ = d.c.send(append(msg, tnIAC, tnSE))
	}
}
