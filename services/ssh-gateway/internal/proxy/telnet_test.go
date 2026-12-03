// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// telnetDevice is a Telnet server like a network device's: it asks for
// the terminal type and window size, echoes, asks for root/root-pw, then
// answers each line with "out:<line>" and a prompt.
type telnetDevice struct {
	addr string
	// passwordOnly asks for a password, without a user name; silent
	// shows no prompt at all; motd is shown once signed in.
	passwordOnly, silent bool
	motd                 string
	prompt               string // "sw-01#" by default

	mu    sync.Mutex
	lines []string // what the shell received
	naws  []string // window sizes received, "COLSxROWS"
	ttype []string // terminal types received
	raw   bytes.Buffer
}

func startTelnetDevice(t *testing.T, opts ...func(*telnetDevice)) *telnetDevice {
	t.Helper()
	d := &telnetDevice{motd: "Welcome to sw-01\r\n", prompt: "sw-01#"}
	for _, o := range opts {
		o(d)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	d.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

func (d *telnetDevice) Lines() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.lines...)
}

func (d *telnetDevice) Sizes() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.naws, ",")
}

func (d *telnetDevice) Types() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.ttype, ",")
}

// deviceReader reads the client's data, its commands taken out.
type deviceReader struct {
	d     *telnetDevice
	c     net.Conn
	echo  bool
	state int
	sb    []byte
	cr    bool
}

func (r *deviceReader) byte() (byte, error) {
	for {
		var b [1]byte
		if _, err := r.c.Read(b[:]); err != nil {
			return 0, err
		}
		r.d.mu.Lock()
		r.d.raw.WriteByte(b[0])
		r.d.mu.Unlock()
		switch r.state {
		case 0:
			if b[0] == tnIAC {
				r.state = 1
				continue
			}
			if r.cr && (b[0] == 0 || b[0] == '\n') {
				r.cr = false
				continue
			}
			r.cr = b[0] == '\r'
			return b[0], nil
		case 1:
			switch b[0] {
			case tnIAC:
				r.state = 0
				return tnIAC, nil
			case tnSB:
				r.sb, r.state = nil, 3
			case tnWILL, tnWONT, tnDO, tnDONT:
				r.state = 2
			default:
				r.state = 0
			}
		case 2:
			r.state = 0
		case 3:
			if b[0] == tnIAC {
				r.state = 4
				continue
			}
			r.sb = append(r.sb, b[0])
		case 4:
			if b[0] == tnSE {
				r.d.mu.Lock()
				switch {
				case len(r.sb) == 5 && r.sb[0] == optNAWS:
					cols := int(r.sb[1])<<8 | int(r.sb[2])
					rows := int(r.sb[3])<<8 | int(r.sb[4])
					r.d.naws = append(r.d.naws, itoa(cols)+"x"+itoa(rows))
				case len(r.sb) > 2 && r.sb[0] == optTType && r.sb[1] == 0:
					r.d.ttype = append(r.d.ttype, string(r.sb[2:]))
				}
				r.d.mu.Unlock()
				r.state = 0
				continue
			}
			r.sb = append(r.sb, b[0])
			r.state = 3
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// line reads a line, echoing it when the shell runs.
func (r *deviceReader) line() (string, error) {
	var b []byte
	for {
		c, err := r.byte()
		if err != nil {
			return "", err
		}
		if c == '\r' || c == '\n' {
			if r.echo {
				_, _ = r.c.Write([]byte("\r\n"))
			}
			return string(b), nil
		}
		if c == 0x15 {
			// Ctrl-U kills the line, as on a device.
			b = b[:0]
			continue
		}
		if r.echo {
			_, _ = r.c.Write([]byte{c})
		}
		b = append(b, c)
	}
}

func (d *telnetDevice) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte{tnIAC, tnDO, optTType, tnIAC, tnDO, optNAWS, tnIAC, tnWILL, optEcho, tnIAC, tnWILL, optSGA,
		tnIAC, tnDO, 39 /* NEW-ENVIRON, refused */, tnIAC, tnSB, optTType, 1, tnIAC, tnSE})
	r := &deviceReader{d: d, c: c}
	if d.silent {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	for {
		user := "root"
		if !d.passwordOnly {
			_, _ = c.Write([]byte("\r\nUser Access Verification\r\n\r\nUsername: "))
			var err error
			if user, err = r.line(); err != nil {
				return
			}
		}
		_, _ = c.Write([]byte("Password: "))
		pw, err := r.line()
		if err != nil {
			return
		}
		if user == "root" && pw == "root-pw" {
			break
		}
		_, _ = c.Write([]byte("\r\n% Login invalid\r\n"))
	}
	_, _ = c.Write([]byte("\r\n" + d.motd + d.prompt))
	r.echo = true
	for {
		l, err := r.line()
		if err != nil {
			return
		}
		d.mu.Lock()
		d.lines = append(d.lines, l)
		d.mu.Unlock()
		if l == "exit" {
			return
		}
		_, _ = c.Write([]byte("out:" + l + "\r\nsw-01#"))
	}
}

func telnetGrant(t *testing.T, d *telnetDevice) Grant {
	g := grantFor(t, d.addr)
	g.Protocol = ProtocolTelnet
	return g
}

func telnetServer() *Server {
	return &Server{Vault: &fakeVault{used: map[string]bool{}}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DialTimeout: 5 * time.Second, TelnetSignIn: 3 * time.Second, TelnetSettle: 300 * time.Millisecond}
}

func TestTelnetSignIn(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		opt  func(*telnetDevice)
		want error
	}{
		{"user and password", func(*telnetDevice) {}, nil},
		{"password only", func(d *telnetDevice) { d.passwordOnly = true }, nil},
		{"banner naming failures", func(d *telnetDevice) { d.motd = "There were 2 failed login attempts.\r\n" }, nil},
		{"no prompt", func(d *telnetDevice) { d.silent = true }, errTelnetPrompt},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := startTelnetDevice(t, c.opt)
			tc, err := telnetServer().connectTelnet(ctx, telnetGrant(t, d))
			if !errors.Is(err, c.want) {
				t.Fatalf("connect: %v, want %v", err, c.want)
			}
			if err != nil {
				return
			}
			defer func() { _ = tc.Close() }()
			// What followed the password is kept for the user.
			if !strings.Contains(string(tc.pending), "sw-01#") {
				t.Fatalf("pending %q", tc.pending)
			}
			if got := d.Types(); got != "xterm-256color" {
				t.Fatalf("terminal types %q", got)
			}
			if got := d.Sizes(); got != "80x24" {
				t.Fatalf("sizes %q", got)
			}
		})
	}

	// Through a jump host or a site connector the connection has no read
	// deadlines: the timers hold all the same.
	noDeadline := func(s *Server) *Server {
		s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			return deadlineless{c}, err
		}
		return s
	}
	start := time.Now()
	quietDevice := startTelnetDevice(t, func(d *telnetDevice) { d.prompt = "sw-01 ~ " })
	tc, err := noDeadline(telnetServer()).connectTelnet(ctx, telnetGrant(t, quietDevice))
	if err != nil || !strings.Contains(string(tc.pending), "sw-01 ~") {
		t.Fatalf("quiet after the password: %v", err)
	}
	_ = tc.Close()
	silent := startTelnetDevice(t, func(d *telnetDevice) { d.silent = true })
	if _, err := noDeadline(telnetServer()).connectTelnet(ctx, telnetGrant(t, silent)); !errors.Is(err, errTelnetPrompt) {
		t.Fatalf("no prompt without deadlines: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("timers too slow: %s", time.Since(start))
	}

	// A wrong password: the device asks again, and the gateway gives up.
	d := startTelnetDevice(t)
	s := telnetServer()
	s.Vault = &passwordVault{pw: "wrong"}
	if _, err := s.connectTelnet(ctx, telnetGrant(t, d)); !errors.Is(err, errTelnetLogin) {
		t.Fatalf("wrong password: %v", err)
	}
	// Only a password signs in.
	g := telnetGrant(t, d)
	g.CredentialType = "ssh_key"
	if _, err := telnetServer().connectTelnet(ctx, g); !errors.Is(err, errTelnetCredential) {
		t.Fatalf("ssh key: %v", err)
	}
	if r, _, _ := connectFailure(errTelnetLogin); r != "target_sign_in_failed" {
		t.Fatalf("reason %q", r)
	}
}

type passwordVault struct{ pw string }

func (v *passwordVault) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	return map[string]string{"password": v.pw}, nil
}

func TestTelnetEscape(t *testing.T) {
	if got := escape([]byte("a\xffb\rc\r\n\r")); !bytes.Equal(got, []byte("a\xff\xffb\r\x00c\r\n\r\x00")) {
		t.Fatalf("escape %q", got)
	}
	var d telnetDecoder
	d.c = &telnetClient{nc: nopConn{}}
	if got := d.feed([]byte("x\xff\xffy\r\x00z\xff\xfb")); string(got) != "x\xffy\rz" {
		t.Fatalf("feed %q", got)
	}
	// A command split across reads.
	if got := d.feed([]byte{optEcho, 'w'}); string(got) != "w" {
		t.Fatalf("split %q", got)
	}
	if got := nawsMessage(255, 24); !bytes.Equal(got, []byte{tnIAC, tnSB, optNAWS, 0, 255, 255, 0, 24, tnIAC, tnSE}) {
		t.Fatalf("naws %v", got)
	}
}

// deadlineless is a connection without read deadlines, as an SSH
// channel is.
type deadlineless struct{ net.Conn }

func (deadlineless) SetReadDeadline(time.Time) error { return errors.New("deadline not supported") }
func (deadlineless) SetDeadline(time.Time) error     { return errors.New("deadline not supported") }

// nopConn takes the decoder's answers.
type nopConn struct{ net.Conn }

func (nopConn) Write(p []byte) (int, error) { return len(p), nil }

// TestTelnetThroughSSH: an SSH client gets a shell on the Telnet device,
// whose lines are recorded and checked against the command policies.
func TestTelnetThroughSSH(t *testing.T) {
	d := startTelnetDevice(t)
	gr := telnetGrant(t, d)
	gr.CommandPolicies = []cmdpolicy.Rule{
		{ID: "p-reload", Name: "No reload", Version: 1, Priority: 100, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchExact,
			Patterns: []string{"reload"}, IgnoreCase: true},
	}
	g := startGateway(t, gr, func(s *Server) { s.TelnetSettle = 300 * time.Millisecond })
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	// Nothing but a shell.
	// A session that started no shell leaves the connection to the next.
	run := mustSession(t, c)
	if _, err := run.Output("show version"); err == nil {
		t.Fatal("command ran on a Telnet target")
	}
	_ = run.Close()
	sub := nextSession(t, c)
	if err := sub.RequestSubsystem("sftp"); err == nil {
		t.Fatal("subsystem on a Telnet target")
	}
	_ = sub.Close()

	sh := nextSession(t, c)
	if err := sh.RequestPty("vt100", 30, 100, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var shown syncBuffer
	sh.Stdout = &shown
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.Contains(shown.String(), "Welcome to sw-01\r\nsw-01#") })
	_, _ = in.Write([]byte("show version\r"))
	waitFor(t, func() bool { return strings.Contains(shown.String(), "out:show version") })
	_, _ = in.Write([]byte("reload\r"))
	waitFor(t, func() bool { return strings.Contains(shown.String(), `refused by the BastionOS policy "No reload"`) })
	_, _ = in.Write([]byte("show clock\r"))
	waitFor(t, func() bool { return strings.Contains(shown.String(), "out:show clock") })
	if got, want := commandsSeen(g.cp.Commanded()), "terminal:show version,terminal:reload:deny=No reload,terminal:show clock"; got != want {
		t.Fatalf("commands\n got %s\nwant %s", got, want)
	}
	if got := strings.Join(d.Lines(), "|"); got != "show version|show clock" {
		t.Fatalf("the device ran %q", got)
	}
	// The window follows the terminal.
	if err := sh.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.HasSuffix(d.Sizes(), "100x30,120x40") })

	// One session per connection: Telnet has one.
	if _, err := c.NewSession(); err == nil {
		t.Fatal("second session on a Telnet target")
	}
	_, _ = in.Write([]byte("exit\r"))
	_ = sh.Wait()
	if r := waitEnd(t, g.cp); r != "target_closed" {
		t.Fatalf("end reason %q", r)
	}
	if calls := g.cp.Calls(); strings.Contains(calls, "host-key") {
		t.Fatalf("a Telnet target has no host key: %s", calls)
	}
}

// nextSession opens a session once the gateway has seen the previous one
// end.
func nextSession(t *testing.T, c *ssh.Client) *ssh.Session {
	t.Helper()
	for range 100 {
		if s, err := c.NewSession(); err == nil {
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no session")
	return nil
}

// TestTelnetSignInFailure: a connection whose sign-in fails ends at once,
// with its reason.
func TestTelnetSignInFailure(t *testing.T) {
	d := startTelnetDevice(t)
	g := startGateway(t, telnetGrant(t, d), func(s *Server) { s.Vault = &passwordVault{pw: "wrong"} })
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err == nil {
		sess, err := c.NewSession()
		if err == nil {
			_ = sess.Shell()
		}
		_ = c.Close()
	}
	if r := waitEnd(t, g.cp); r != "failed:target_sign_in_failed" {
		t.Fatalf("end reason %q", r)
	}
}

func TestWebTelnet(t *testing.T) {
	env, opt := withRecorder(t)
	d := startTelnetDevice(t)
	gr := grantFor(t, d.addr)
	gr.Mode = ProtocolTelnet
	url, cp := startWeb(t, gr, opt, func(s *Server) { s.TelnetSettle = 300 * time.Millisecond })
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok", Cols: 100, Rows: 30})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" || m.Asset != "web-01" || m.Account != "root" {
		t.Fatalf("ready: %+v", m)
	}
	c.waitShown(&shown, "sw-01#")
	c.typeText("show run\r")
	c.waitShown(&shown, "out:show run")
	if got := d.Sizes(); !strings.HasSuffix(got, "100x30") {
		t.Fatalf("sizes %q", got)
	}
	_ = c.ws.Close(1000, "")
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
	if got := commandsSeen(cp.Commanded()); got != "terminal:show run" {
		t.Fatalf("commands %s", got)
	}
	r := waitRecordings(t, cp, 1)
	_, events := env.replay(t, gr, r[0])
	if out := eventsOf(events, "o"); !strings.Contains(out, "Welcome to sw-01") || !strings.Contains(out, "out:show run") ||
		strings.Contains(out, "root-pw") {
		t.Fatalf("recorded %q", out)
	}
}
