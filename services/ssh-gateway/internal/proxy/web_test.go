// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// startWeb serves web terminals for grant.
func startWeb(t *testing.T, grant Grant, opts ...func(*Server)) (string, *fakeCP) {
	t.Helper()
	cp := &fakeCP{grant: grant, ended: make(chan string, 10)}
	s := &Server{CP: cp, Vault: &fakeVault{used: map[string]bool{}}, HostKey: signer(t),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second}
	for _, o := range opts {
		o(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(s.WebHandler(ctx, nil))
	t.Cleanup(func() { cancel(); srv.Close() })
	return "ws" + strings.TrimPrefix(srv.URL, "http") + WebPath, cp
}

type webClient struct {
	t  *testing.T
	ws *websocket.Conn
}

func dialWeb(t *testing.T, url string, h http.Header) (*webClient, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	return &webClient{t: t, ws: ws}, nil
}

func (c *webClient) send(m webMessage) {
	c.t.Helper()
	b, _ := json.Marshal(m)
	if err := c.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *webClient) typeText(s string) {
	c.t.Helper()
	if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte(s)); err != nil {
		c.t.Fatal(err)
	}
}

// next returns the next control message; terminal output read on the way
// is appended to shown.
func (c *webClient) next(shown *strings.Builder) webMessage {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		typ, data, err := c.ws.Read(ctx)
		if err != nil {
			c.t.Fatalf("read: %v (shown %q)", err, shown.String())
		}
		if typ == websocket.MessageBinary {
			shown.Write(data)
			continue
		}
		var m webMessage
		if err := json.Unmarshal(data, &m); err != nil {
			c.t.Fatal(err)
		}
		return m
	}
}

// waitShown reads terminal output until it contains s.
func (c *webClient) waitShown(shown *strings.Builder, s string) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for !strings.Contains(shown.String(), s) {
		typ, data, err := c.ws.Read(ctx)
		if err != nil {
			c.t.Fatalf("waiting for %q: %v (shown %q)", s, err, shown.String())
		}
		if typ != websocket.MessageBinary {
			c.t.Fatalf("control message %s while waiting for %q", data, s)
		}
		shown.Write(data)
	}
}

func TestWebTerminal(t *testing.T) {
	env, opt := withRecorder(t)
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startWeb(t, gr, opt)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok", Cols: 100, Rows: 30})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" || m.Asset != "web-01" || m.Account != "root" || m.Connection != "c1" || m.Recorded == nil {
		t.Fatalf("ready: %+v", m)
	}
	c.typeText("echo web\r\n")
	c.waitShown(&shown, "echo web\r\n")
	c.send(webMessage{Type: "resize", Cols: 120, Rows: 40})
	c.typeText("ls\r\n")
	c.waitShown(&shown, "ls\r\n")
	// The browser goes away.
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
	if got, want := cp.Calls(), "terminal,host-key,start,end:client_disconnected"; got != want {
		t.Fatalf("calls\n got %s\nwant %s", got, want)
	}
	var lines []string
	for _, it := range cp.Commanded() {
		if it.Source != SourceTerminal || it.Channel != 1 {
			t.Fatalf("command %+v", it)
		}
		lines = append(lines, it.Command)
	}
	if strings.Join(lines, "|") != "echo web|ls" {
		t.Fatalf("commands %q", lines)
	}
	r := waitRecordings(t, cp, 1)
	h, events := env.replay(t, gr, r[0])
	if h.Width != 100 || h.Height != 30 {
		t.Fatalf("header %+v", h)
	}
	if out := eventsOf(events, "o"); out != "echo web\r\nls\r\n" {
		t.Fatalf("recorded %q", out)
	}
	if rs := eventsOf(events, "r"); rs != "120x40" {
		t.Fatalf("resizes %q", rs)
	}

	// A ticket is used once.
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	if m := c.next(&shown); m.Type != "error" || m.Code != "UNAUTHENTICATED" {
		t.Fatalf("second use: %+v", m)
	}
}

func TestWebTerminalRefusals(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startWeb(t, gr)

	// A page of another site cannot open a terminal.
	if _, err := dialWeb(t, url, http.Header{"Origin": {"https://elsewhere.example"}}); err == nil {
		t.Fatal("foreign origin accepted")
	}
	const relayID = "01a1f59e-aa4d-72ba-9a50-ee100b829433"
	// A marker that names no relay opens nothing (ADR-0043).
	for _, v := range []string{"", "unknown"} {
		if _, err := dialWeb(t, url, http.Header{"X-Bastion-Entry": {v}}); err == nil {
			t.Fatalf("a web terminal opened with the relay marker %q", v)
		}
	}
	// Through a relay, no live view nor shared session: the control plane
	// is not even asked.
	var shown strings.Builder
	for _, typ := range []string{"watch", "join"} {
		c, err := dialWeb(t, url, http.Header{"X-Bastion-Entry": {relayID}})
		if err != nil {
			t.Fatal(err)
		}
		c.send(webMessage{Type: typ, Ticket: "ticket-ok"})
		if m := c.next(&shown); m.Type != "error" || m.Code != "ACCESS_DENIED" {
			t.Fatalf("%s through a relay: %+v", typ, m)
		}
	}
	// A terminal through a relay names it to the control plane, which
	// decides.
	c, err := dialWeb(t, url, http.Header{"X-Bastion-Entry": {relayID}})
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "forged"})
	if m := c.next(&shown); m.Type != "error" || m.Code != "UNAUTHENTICATED" {
		t.Fatalf("through a relay: %+v", m)
	}
	if got := cp.Calls(); got != "terminal via "+relayID {
		t.Fatalf("calls %q", got)
	}
	// The first message must start the terminal.
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.typeText("ls\r")
	if m := c.next(&shown); m.Type != "error" || m.Code != "BAD_REQUEST" {
		t.Fatalf("no start: %+v", m)
	}
	// An unknown ticket.
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "forged"})
	if m := c.next(&shown); m.Type != "error" || m.Code != "UNAUTHENTICATED" || !strings.Contains(m.Message, "expired") {
		t.Fatalf("forged ticket: %+v", m)
	}
	if cp.Calls() != "terminal via "+relayID+",terminal" {
		t.Fatalf("calls %s", cp.Calls())
	}

	// A decision for files only opens no shell.
	gr.Actions = []string{"download"}
	url, cp = startWeb(t, gr)
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	if m := c.next(&shown); m.Type != "error" || m.Code != "ACCESS_DENIED" {
		t.Fatalf("files only: %+v", m)
	}
	if r := waitEnd(t, cp); r != "failed:shell_not_allowed" {
		t.Fatalf("end %q", r)
	}
	if strings.Contains(cp.Calls(), "host-key") {
		t.Fatalf("target reached: %s", cp.Calls())
	}
}

func TestWebTerminalEnds(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	terminate := make(chan struct{})
	url, cp := startWeb(t, gr, func(s *Server) { s.HeartbeatInterval = 20 * time.Millisecond })
	cp.heartbeat = func() (bool, error) {
		select {
		case <-terminate:
			return true, nil
		default:
			return false, nil
		}
	}
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	// An administrator terminates the connection: the browser is told.
	close(terminate)
	if m := c.next(&shown); m.Type != "exit" || m.Reason != ReasonTerminated {
		t.Fatalf("exit: %+v", m)
	}
	if r := waitEnd(t, cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}

	// A grant that expires ends the terminal.
	gr.ExpiresAt = time.Now().Add(300 * time.Millisecond)
	gr.Credential.Token = "s.w2"
	url, cp = startWeb(t, gr)
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	if m := c.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	if m := c.next(&shown); m.Type != "exit" || m.Reason != "expired" {
		t.Fatalf("exit: %+v", m)
	}
	if r := waitEnd(t, cp); r != "expired" {
		t.Fatalf("end %q", r)
	}
}

// The shell's exit status always reaches the browser.
func TestWebTerminalExitStatus(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	for i := range 20 {
		gr.Credential.Token = "s.w" + string(rune('a'+i))
		url, cp := startWeb(t, gr)
		c, err := dialWeb(t, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
		var shown strings.Builder
		if m := c.next(&shown); m.Type != "ready" {
			t.Fatalf("ready: %+v", m)
		}
		c.typeText("\x04") // Ctrl-D: the shell exits
		if m := c.next(&shown); m.Type != "exit" || m.Status == nil || *m.Status != 0 || m.Reason != "target_closed" {
			t.Fatalf("run %d: exit %+v", i, m)
		}
		waitEnd(t, cp)
	}
}

// stuckTarget accepts root/root-pw and a session, then never answers.
func stuckTarget(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if m.User() == "root" && string(pw) == "root-pw" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					_, creqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func() {
						for range creqs { // never replied
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// A target that never opens the shell does not hold the terminal: a
// termination, or the browser leaving, ends it.
func TestWebTerminalStuckTarget(t *testing.T) {
	gr := grantFor(t, stuckTarget(t))
	url, cp := startWeb(t, gr, func(s *Server) { s.HeartbeatInterval = 20 * time.Millisecond })
	cp.heartbeat = func() (bool, error) { return true, nil }
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "exit" || m.Reason != ReasonTerminated {
		t.Fatalf("exit: %+v", m)
	}
	if r := waitEnd(t, cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}

	gr.Credential.Token = "s.w2"
	url, cp = startWeb(t, gr)
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	waitCalls(t, cp, "start")
	time.Sleep(100 * time.Millisecond) // the shell is being asked for
	_ = c.ws.CloseNow()
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
}

// An ad hoc run (ADR-0035): the gateway runs the grant's command without a
// terminal, relays stdout and stderr, records them, reports the command and
// its exit status, and ends.
func TestWebExec(t *testing.T) {
	env, opt := withRecorder(t)
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Command = "exec", "uptime --token=s3cr3t"
	url, cp := startWeb(t, gr, opt)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" || m.Mode != "exec" || m.Connection != "c1" {
		t.Fatalf("ready: %+v", m)
	}
	c.typeText("ignored") // no input reaches the command
	m := c.next(&shown)
	if m.Type != "exit" || m.Status == nil || *m.Status != 3 || m.Reason != "command_ended" {
		t.Fatalf("exit: %+v (shown %q)", m, shown.String())
	}
	if !strings.Contains(shown.String(), "ran: uptime --token=s3cr3t") || !strings.Contains(shown.String(), "warn") {
		t.Fatalf("shown %q", shown.String())
	}
	if r := waitEnd(t, cp); r != "command_ended" {
		t.Fatalf("end reason %q", r)
	}
	items := cp.Commanded()
	if len(items) != 2 || items[0].Source != SourceExec || items[0].Command != "uptime --token=***" || !items[0].Redacted ||
		items[1].ExitStatus == nil || *items[1].ExitStatus != 3 {
		t.Fatalf("commands %+v", items)
	}
	r := waitRecordings(t, cp, 1)
	_, events := env.replay(t, gr, r[0])
	if out := eventsOf(events, "o"); !strings.Contains(out, "ran: uptime") {
		t.Fatalf("recorded %q", out)
	}
}

// A command policy refuses the command before it reaches the target; a
// grant without connect, or without a command, runs nothing.
func TestWebExecRefusals(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Command = "exec", "reboot"
	gr.CommandPolicies = []cmdpolicy.Rule{{ID: "p1", Name: "No reboot", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchExact, Patterns: []string{"reboot"}}}
	url, cp := startWeb(t, gr)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "error" || m.Code != "COMMAND_REFUSED" || !strings.Contains(m.Message, "No reboot") {
		t.Fatalf("refusal: %+v", m)
	}
	if r := waitEnd(t, cp); r != "command_refused" {
		t.Fatalf("end reason %q", r)
	}
	if items := cp.Commanded(); len(items) != 1 || items[0].Policy == nil || items[0].Policy.Action != "deny" {
		t.Fatalf("commands %+v", items)
	}

	for _, g := range []Grant{
		func() Grant { g := gr; g.CommandPolicies = nil; g.Actions = []string{"download"}; return g }(),
		func() Grant { g := gr; g.CommandPolicies = nil; g.Command = " "; return g }(),
	} {
		url, cp := startWeb(t, g)
		c, err := dialWeb(t, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
		if m := c.next(&shown); m.Type != "error" {
			t.Fatalf("refusal: %+v", m)
		}
		waitEnd(t, cp)
		if len(cp.Commanded()) != 0 {
			t.Fatalf("a refused grant ran a command")
		}
	}
}

// A target that never answers the exec request: a termination or the
// browser leaving still ends the connection, and nothing runs after.
func TestWebExecStuckTarget(t *testing.T) {
	gr := grantFor(t, stuckTarget(t))
	gr.Mode, gr.Command = "exec", "uptime"
	url, cp := startWeb(t, gr, func(s *Server) { s.HeartbeatInterval = 20 * time.Millisecond })
	cp.heartbeat = func() (bool, error) { return true, nil }
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	if r := waitEnd(t, cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}

	gr.Credential.Token = "s.w2"
	url, cp = startWeb(t, gr)
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	waitCalls(t, cp, "start")
	time.Sleep(100 * time.Millisecond) // the command is being sent
	_ = c.ws.CloseNow()
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
}

// TestWebTerminalBroadcast: lines typed while the console says the
// terminal is in a broadcast name it (ADR-0148); a bad group is ignored.
func TestWebTerminalBroadcast(t *testing.T) {
	_, opt := withRecorder(t)
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startWeb(t, gr, opt)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok", Cols: 100, Rows: 30})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	const group = "0193d1a8-5c3e-7b6a-9f00-2b3c4d5e6f70"
	c.send(webMessage{Type: "broadcast", Group: group})
	c.typeText("echo one\r\n")
	c.waitShown(&shown, "echo one\r\n")
	c.send(webMessage{Type: "broadcast", Group: "not-a-group"})
	c.typeText("echo two\r\n")
	c.waitShown(&shown, "echo two\r\n")
	c.send(webMessage{Type: "broadcast"})
	c.typeText("echo three\r\n")
	c.waitShown(&shown, "echo three\r\n")
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	waitEnd(t, cp)
	var got []string
	for _, it := range cp.Commanded() {
		got = append(got, it.Command+":"+it.Broadcast)
	}
	if want := "echo one:" + group + "|echo two:" + group + "|echo three:"; strings.Join(got, "|") != want {
		t.Fatalf("commands\n got %s\nwant %s", strings.Join(got, "|"), want)
	}
}
