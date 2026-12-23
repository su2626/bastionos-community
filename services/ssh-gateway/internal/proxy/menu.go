// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// The terminal menu (ADR-0161): a user who signs in with their name alone
// gets the list of the machines they may open, in their terminal, instead of
// a target. What they pick is asked of the control plane as if they had
// named it in the login name: same decision, same recording, same policies,
// one connection each. The list is only a view.

// TargetItem is one account of a machine the user may open a shell with.
type TargetItem struct {
	Org      string `json:"org"`
	OrgName  string `json:"org_name"`
	Asset    string `json:"asset"`
	Address  string `json:"address"`
	Account  string `json:"account"`
	Protocol string `json:"protocol"`
	Platform string `json:"platform"`
	Folder   string `json:"folder"`  // the folders above it, joined by "/"
	Remarks  string `json:"remarks"` // one line
}

// TargetList is what the menu shows.
type TargetList struct {
	Items     []TargetItem `json:"items"`
	Truncated bool         `json:"truncated,omitempty"`
}

// TargetLister is a control plane that lists what a session's user may
// open.
type TargetLister interface {
	Targets(ctx context.Context, session, client, relay string) (TargetList, error)
	// InUse tells that the session's user is at work, on a target opened
	// from the menu, so that the session does not expire as idle.
	InUse(ctx context.Context, session, client, relay string) error
}

func menuRequest(session, client, relay string) map[string]string {
	body := map[string]string{"session": session, "client_address": client}
	if relay != "" {
		body["relay_id"] = relay
	}
	return body
}

// Targets implements TargetLister.
func (c *HTTPControlPlane) Targets(ctx context.Context, session, client, relay string) (TargetList, error) {
	var l TargetList
	err := c.call(ctx, "/targets", menuRequest(session, client, relay), &l)
	return l, err
}

// InUse implements TargetLister.
func (c *HTTPControlPlane) InUse(ctx context.Context, session, client, relay string) error {
	return c.call(ctx, "/session", menuRequest(session, client, relay), nil)
}

const (
	// menuIdle closes a menu nobody uses.
	menuIdle = 10 * time.Minute
	// menuInUse is how often a session whose user works on a target is
	// reported in use.
	menuInUse = time.Minute
	// menuStart is how long the client has to ask for a terminal.
	menuStart = 30 * time.Second
	// menuEscape is how long the rest of an arrow's sequence may take.
	menuEscape = 50 * time.Millisecond
)

const (
	msgMenuUsage   = "The BastionOS menu needs a terminal. For a command or files, log in as <user>#<account>@<asset>."
	msgMenuOne     = "one menu per connection: close it first, or log in as <user>#<account>@<asset>"
	msgMenuExpired = "Your BastionOS session has ended: sign in again."
	msgMenuIdle    = "Closed after 10 minutes without a key pressed."
)

// menu is the terminal menu of one connection.
type menu struct {
	s    *Server
	c    *conn
	ch   ssh.Channel
	in   *menuInput
	term menuTerminal
	view menuView

	mu sync.Mutex
	// session takes the terminal's resizes while a target is open.
	session *menuChannel
	resized chan struct{} // one resize to draw
	// full: the menu holds the terminal's alternate screen.
	full bool
	// pressed: a key was typed since the session was last reported in use.
	pressed atomic.Bool
}

// menuTerminal is the user's terminal, as asked by pty-req.
type menuTerminal struct {
	term       string
	cols, rows uint32
	modes      string
}

type ptyRequest struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

type windowChange struct{ Cols, Rows, Width, Height uint32 }

// serveMenu runs the menu on the first session of the connection, until the
// user leaves it or disconnects.
func (s *Server) serveMenu(ctx context.Context, c *conn, chans <-chan ssh.NewChannel) {
	timer := time.NewTimer(menuStart)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case nch, ok := <-chans:
			if !ok {
				return
			}
			if nch.ChannelType() != "session" {
				_ = nch.Reject(ssh.Prohibited, "only sessions are allowed through BastionOS")
				continue
			}
			ch, reqs, err := nch.Accept()
			if err != nil {
				return
			}
			go func() {
				for nch := range chans {
					_ = nch.Reject(ssh.ResourceShortage, msgMenuOne)
				}
			}()
			s.menuSession(ctx, c, ch, reqs)
			return
		}
	}
}

// menuSession waits for the client to ask for a shell on a terminal, then
// runs the menu.
func (s *Server) menuSession(ctx context.Context, c *conn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	leave := func(status uint32) {
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	}
	m := &menu{s: s, c: c, ch: ch, resized: make(chan struct{}, 1)}
	timer := time.NewTimer(menuStart)
	defer timer.Stop()
	for shell := false; !shell; {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case r, ok := <-reqs:
			if !ok {
				return
			}
			switch r.Type {
			case "pty-req":
				var p ptyRequest
				ok := ssh.Unmarshal(r.Payload, &p) == nil
				if ok {
					m.term = menuTerminal{term: p.Term, cols: p.Cols, rows: p.Rows, modes: p.Modes}
				}
				_ = r.Reply(ok, nil)
			case "shell", "exec", "subsystem":
				if shell = r.Type == "shell" && m.term.term != ""; !shell {
					_ = r.Reply(true, nil)
					_, _ = io.WriteString(ch.Stderr(), msgMenuUsage+"\r\n")
					leave(1)
					return
				}
				_ = r.Reply(true, nil)
			default:
				_ = r.Reply(false, nil)
			}
		}
	}
	mctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		m.requests(reqs)
		cancel(errClientGone) // the client closed the channel or disconnected
	}()
	m.in = newMenuInput(mctx, ch, func() { m.pressed.Store(true) })
	end, err := m.run(mctx)
	m.screen(false)
	if err != nil {
		return
	}
	if end != "" {
		m.write(end + "\r\n")
	}
	leave(0)
}

// requests follows the terminal: its size goes to the target when one is
// open, to the menu otherwise.
func (m *menu) requests(reqs <-chan *ssh.Request) {
	for r := range reqs {
		var p windowChange
		if r.Type == "window-change" && ssh.Unmarshal(r.Payload, &p) == nil && p.Cols > 0 && p.Rows > 0 {
			m.mu.Lock()
			m.term.cols, m.term.rows = p.Cols, p.Rows
			open := m.session
			m.mu.Unlock()
			if open == nil {
				select {
				case m.resized <- struct{}{}:
				default:
				}
			}
		}
		m.mu.Lock()
		open := m.session
		m.mu.Unlock()
		if open != nil && (r.Type == "window-change" || r.Type == "signal" || r.Type == "break") {
			open.request(r.Type, r.Payload)
		}
		_ = r.Reply(r.Type == "keepalive@openssh.com", nil)
	}
}

func (m *menu) size() (cols, rows int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clampSize(m.term.cols), clampSize(m.term.rows)
}

func (m *menu) write(text string) { _, _ = io.WriteString(m.ch, text) }

// errMenuLeft ends a menu whose client is gone, or whose gateway stops.
var errMenuLeft = errors.New("menu left")

// errClientGone is why the context of a menu ends when its client closes the
// channel or disconnects, rather than the gateway stops.
var errClientGone = errors.New("client gone")

// screen takes the terminal's alternate screen for the menu, or gives back
// the user's own.
func (m *menu) screen(full bool) {
	if full == m.full {
		return
	}
	m.full = full
	if full {
		m.write(screenEnter)
	} else {
		m.write(screenLeave)
	}
}

// run shows the menu and opens what the user picks, until they quit, with
// what to tell them then, or until the connection ends.
func (m *menu) run(ctx context.Context) (end string, err error) {
	m.view = menuView{user: m.c.menu}
	if end := m.load(ctx); end != "" {
		return end, nil
	}
	idle := time.NewTimer(menuIdle)
	defer idle.Stop()
	for {
		m.screen(true)
		m.write(m.view.draw(m.size()))
		var typed []byte
		if typed = m.in.left(); len(typed) == 0 {
			select {
			case <-ctx.Done():
				return "", errMenuLeft
			case <-idle.C:
				return msgMenuIdle, nil
			case <-m.resized:
				continue
			case b, ok := <-m.in.chunks:
				if !ok {
					return "", errMenuLeft
				}
				typed = b
			}
		}
		if len(typed) == 1 && typed[0] == 0x1b {
			// Escape, or an arrow whose sequence was cut on its way.
			select {
			case b := <-m.in.chunks:
				typed = append(typed, b...)
			case <-time.After(menuEscape):
			}
		}
		idle.Reset(menuIdle)
		_, rows := m.size()
		for _, k := range menuKeys(typed) {
			action := m.view.key(k, rows)
			switch action {
			case menuQuit:
				return "", nil
			case menuReload:
				if end := m.load(ctx); end != "" {
					return end, nil
				}
			case menuOpen:
				item, ok := m.view.selected()
				if !ok {
					continue
				}
				m.view.card = false
				m.screen(false)
				msg, expired := m.open(ctx, item)
				if ctx.Err() != nil {
					return "", errMenuLeft
				}
				if expired {
					return msg, nil
				}
				m.write(terminalReset)
				m.view.status = msg
				idle.Reset(menuIdle)
			}
			if action == menuOpen {
				break // what was typed with it was for the target
			}
		}
	}
}

// load reads the list of targets again. It returns why the menu must end,
// or "".
func (m *menu) load(ctx context.Context) string {
	l, ok := m.s.CP.(TargetLister)
	if !ok {
		return msgUnavailable
	}
	lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	list, err := l.Targets(lctx, m.c.session, m.c.client, m.c.relay)
	switch {
	case err == nil:
		m.view.load(list)
		return ""
	case Code(err) == "UNAUTHENTICATED", Code(err) == "RELAY_REFUSED":
		return msgMenuExpired
	}
	m.s.Log.Warn("ssh menu: targets not listed", "client_address", m.c.client, "error", err.Error())
	if !m.view.loaded {
		return msgUnavailable
	}
	m.view.status = msgUnavailable
	return ""
}

// open asks for a connection to item and relays the session until it ends.
// It returns what to tell the user, and whether their BastionOS session has
// ended.
func (m *menu) open(ctx context.Context, item TargetItem) (msg string, expired bool) {
	name := printable(item.Account + "@" + item.Asset)
	m.write("Connecting to " + name + "... (Ctrl-C to cancel)\r\n")
	octx, cancel := context.WithCancel(ctx)
	defer cancel()
	last := ""
	said := func(_, text string, _ []string, _ []bool) ([]string, error) {
		if octx.Err() != nil {
			return nil, nil
		}
		last = printable(text)
		m.write(last + "\r\n")
		return nil, nil
	}
	// While BastionOS decides, waits for a reviewer and connects, Ctrl-C
	// cancels, and nothing else typed is kept.
	var g Grant
	var o *openedGrant
	var err error
	var failure string
	m.in.interruptible(cancel, func() {
		target := Target{Account: item.Account, Asset: item.Asset, Org: item.Org}
		if g, err = m.c.authorize(octx, target, said); err != nil {
			return
		}
		if !g.May("connect") {
			m.s.end(g, true, "shell_not_allowed")
			failure = msgDenied
			return
		}
		o, failure = m.s.openGrant(octx, g)
	})
	switch {
	case Code(err) == "UNAUTHENTICATED":
		return msgMenuExpired, true
	case octx.Err() != nil:
		if o != nil {
			_ = o.target.Close()
			m.s.end(g, true, "client_disconnected")
		}
		return "Cancelled: " + name + ".", false
	case err != nil:
		if last == "" {
			last = msgUnavailable
		}
		return name + ": " + last, false
	case o == nil:
		return name + ": " + failure, false
	}
	m.s.Log.Info("ssh connection authorized", "connection_id", g.ID, "user", m.c.menu, "asset", g.AssetName,
		"account", g.Username, "client_address", m.c.client, "relay_id", m.c.relay, "client", "menu")
	return m.relay(ctx, o, name), false
}

// Why a session opened from the menu ended, for the user.
var menuEnds = map[string]string{
	ReasonTerminated:       "%s: ended by an administrator.",
	ReasonControlPlaneLost: "%s: ended, BastionOS lost its control plane.",
	"expired":              "%s: ended, its time is over.",
	"target_closed":        "%s: the machine closed the connection.",
}

// relay relays the session of an opened grant and records its end.
func (m *menu) relay(ctx context.Context, o *openedGrant, name string) string {
	g := o.grant
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	done := make(chan string, 3)
	go func() { _ = o.target.Wait(); done <- "target_closed" }()
	go m.s.heartbeat(cctx, g, done)

	m.mu.Lock()
	t := m.term
	ch := newMenuChannel(m.ch, m.in)
	ch.request("pty-req", ssh.Marshal(ptyRequest{Term: t.term, Cols: t.cols, Rows: t.rows, Modes: t.modes}))
	ch.request("shell", nil)
	m.session = ch
	m.mu.Unlock()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		m.s.relayChannel(cctx, ch, o, 1, true)
	}()

	inUse := time.NewTicker(menuInUse)
	defer inUse.Stop()
	reason := ""
	for reason == "" {
		select {
		case <-ended:
			// The shell ended: a client that named the target would have
			// disconnected.
			reason = "client_disconnected"
		case reason = <-done:
			if reason == "target_closed" {
				// The shell's own end closes some targets: what they last
				// wrote is still on its way.
				select {
				case <-ended:
				case <-time.After(2 * time.Second):
				}
			}
		case <-cctx.Done():
			switch {
			case ctx.Err() == nil:
				reason = "expired"
			case errors.Is(context.Cause(ctx), errClientGone):
				reason = "client_disconnected"
			default:
				reason = "gateway_shutdown"
			}
		case <-inUse.C:
			if l, ok := m.s.CP.(TargetLister); ok && m.pressed.Swap(false) {
				uctx, ucancel := context.WithTimeout(cctx, 10*time.Second)
				if err := l.InUse(uctx, m.c.session, m.c.client, m.c.relay); err != nil {
					m.s.Log.Info("ssh menu: session not refreshed", "client_address", m.c.client, "error", err.Error())
				}
				ucancel()
			}
		}
	}
	cancel()
	m.mu.Lock()
	m.session = nil
	m.mu.Unlock()
	_ = ch.Close()
	_ = o.target.Close()
	<-ended
	m.s.end(g, false, reason)
	m.s.Log.Info("ssh connection ended", "connection_id", g.ID, "reason", reason)
	if ch.rejected != "" {
		return name + ": " + ch.rejected
	}
	if text, ok := menuEnds[reason]; ok {
		return fmt.Sprintf(text, name)
	}
	return "Session on " + name + " ended."
}

// menuInput reads the user's channel once, for the menu and for the
// sessions opened from it in turn: whoever reads after a session gets what
// was typed after it.
type menuInput struct {
	chunks chan []byte
	gone   <-chan struct{}

	mu   sync.Mutex // held by the one who reads
	rest []byte
}

func newMenuInput(ctx context.Context, r io.Reader, pressed func()) *menuInput {
	in := &menuInput{chunks: make(chan []byte), gone: ctx.Done()}
	go func() {
		defer close(in.chunks)
		for {
			b := make([]byte, 4096)
			n, err := r.Read(b)
			if n > 0 {
				pressed()
				select {
				case in.chunks <- b[:n]:
				case <-in.gone:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

// read is io.Reader's Read for a session, until stop closes.
func (in *menuInput) read(p []byte, stop <-chan struct{}) (int, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	select {
	case <-stop:
		return 0, io.EOF
	default:
	}
	if len(in.rest) == 0 {
		select {
		case <-stop:
			return 0, io.EOF
		case b, ok := <-in.chunks:
			if !ok {
				return 0, io.EOF
			}
			in.rest = b
		}
	}
	n := copy(p, in.rest)
	in.rest = in.rest[n:]
	return n, nil
}

// left takes what a session did not read of what it was given.
func (in *menuInput) left() []byte {
	in.mu.Lock()
	defer in.mu.Unlock()
	b := in.rest
	in.rest = nil
	return b
}

// interruptible runs f while nothing typed matters but Ctrl-C, which calls
// cancel.
func (in *menuInput) interruptible(cancel context.CancelFunc, f func()) {
	stop, idle := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(idle)
		b := make([]byte, 256)
		for {
			n, err := in.read(b, stop)
			if err != nil {
				select {
				case <-stop:
				default:
					cancel() // the client is gone
				}
				return
			}
			for _, c := range b[:n] {
				if c == 3 {
					cancel()
				}
			}
		}
	}()
	f()
	close(stop)
	<-idle
}

// menuChannel is the user's channel as a session opened from the menu sees
// it: the target's session ends without ending the user's.
type menuChannel struct {
	ch   ssh.Channel
	in   *menuInput
	stop chan struct{}

	mu   sync.Mutex // guards reqs against Close
	reqs chan *ssh.Request
	over bool
	// rejected is why the session did not open.
	rejected string
}

// menuRequests bounds the requests waiting for a session (resizes, mostly);
// beyond, they are dropped.
const menuRequests = 64

func newMenuChannel(ch ssh.Channel, in *menuInput) *menuChannel {
	return &menuChannel{ch: ch, in: in, stop: make(chan struct{}), reqs: make(chan *ssh.Request, menuRequests)}
}

// request passes a request of the user on to the session. Its answer is not
// awaited: the menu answered the user already.
func (c *menuChannel) request(typ string, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return
	}
	select {
	case c.reqs <- &ssh.Request{Type: typ, Payload: payload}:
	default:
	}
}

// Accept implements ssh.NewChannel.
func (c *menuChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) { return c, c.reqs, nil }

// Reject implements ssh.NewChannel.
func (c *menuChannel) Reject(_ ssh.RejectionReason, message string) error {
	c.rejected = message
	return c.Close()
}

// ChannelType implements ssh.NewChannel.
func (c *menuChannel) ChannelType() string { return "session" }

// ExtraData implements ssh.NewChannel.
func (c *menuChannel) ExtraData() []byte { return nil }

func (c *menuChannel) Read(p []byte) (int, error) { return c.in.read(p, c.stop) }

func (c *menuChannel) Write(p []byte) (int, error) {
	select {
	case <-c.stop:
		return 0, io.EOF
	default:
		return c.ch.Write(p)
	}
}

// Close ends the session, not the user's channel.
func (c *menuChannel) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.over {
		c.over = true
		close(c.stop)
		close(c.reqs)
	}
	return nil
}

// CloseWrite implements ssh.Channel: the user's channel stays open.
func (c *menuChannel) CloseWrite() error { return nil }

// SendRequest implements ssh.Channel: how the target's shell exited is not
// how the menu does.
func (c *menuChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }

// Stderr implements ssh.Channel.
func (c *menuChannel) Stderr() io.ReadWriter { return c.ch.Stderr() }
