// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// terminal is a user in front of the menu.
type terminal struct {
	t    *testing.T
	sess *ssh.Session
	in   io.WriteCloser
	mu   sync.Mutex
	out  strings.Builder
	// read is how much of out was already waited for.
	read int
}

func (m *terminal) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.out.Write(p)
}

// expect waits for text in what was shown since the last expect.
func (m *terminal) expect(text string) {
	m.t.Helper()
	for range 200 {
		m.mu.Lock()
		i := strings.Index(m.out.String()[m.read:], text)
		if i >= 0 {
			m.read += i + len(text)
		}
		m.mu.Unlock()
		if i >= 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.t.Fatalf("no %q in %q", text, m.out.String()[m.read:])
}

func (m *terminal) typed(keys string) {
	m.t.Helper()
	if _, err := io.WriteString(m.in, keys); err != nil {
		m.t.Fatal(err)
	}
}

func openMenu(t *testing.T, g *gateway) (*terminal, *ssh.Client) {
	t.Helper()
	key := signer(t)
	g.cp.userKey, g.cp.keyState = key.PublicKey(), "complete"
	c, _, err := g.dialKey("alice", nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	m := &terminal{t: t, sess: mustSession(t, c)}
	m.sess.Stdout, m.sess.Stderr = m, m
	if m.in, err = m.sess.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := m.sess.RequestPty("xterm", 24, 90, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := m.sess.Shell(); err != nil {
		t.Fatal(err)
	}
	return m, c
}

// noteRecorder writes down what it is told.
type noteRecorder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (r *noteRecorder) note(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(&r.b, format+";", args...)
}

func (r *noteRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.b.String()
}

func (r *noteRecorder) Begin(context.Context, Grant, int) (ChannelRecording, error) { return r, nil }
func (r *noteRecorder) Size(cols, rows int)                                         { r.note("size %dx%d", cols, rows) }
func (r *noteRecorder) Start(string) error                                          { r.note("shell"); return nil }
func (r *noteRecorder) Output(p []byte) error                                       { r.note("%s", p); return nil }
func (r *noteRecorder) Resize(cols, rows int) error                                 { r.note("resize %dx%d", cols, rows); return nil }
func (r *noteRecorder) Finish()                                                     { r.note("finish") }

func menuGateway(t *testing.T, opts ...func(*Server)) *gateway {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), opts...)
	g.cp.targets = []TargetItem{
		{Org: "acme", OrgName: "Acme", Asset: "db-01", Address: "10.0.0.2", Account: "root", Protocol: "ssh"},
		{Org: "acme", OrgName: "Acme", Asset: "web-01", Address: "10.0.0.1", Account: "root", Protocol: "ssh"},
	}
	return g
}

func TestMenuOpensWhatTheUserPicks(t *testing.T) {
	rec := &noteRecorder{}
	g := menuGateway(t, func(s *Server) { s.Recorder, s.HeartbeatInterval = rec, 50*time.Millisecond })
	m, c := openMenu(t, g)
	m.expect("2 / 2")
	m.expect("> db-01")

	// Search, open, work, leave: back to the menu, still searching.
	m.typed("WEB")
	m.expect("1 / 2")
	m.expect("> web-01")
	m.typed("\r")
	m.expect("Connecting to root@web-01")
	waitCalls(t, g.cp, "start")
	m.typed("hello target\n")
	m.expect("hello target\n")
	m.typed("\x04")
	if r := waitEnd(t, g.cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
	m.expect("1 / 2")
	m.expect("Session on root@web-01 ended.")
	// The recording holds the session, never the menu.
	if got := strings.ReplaceAll(rec.String(), ";", ""); got != "size 90x24shellhello target\nfinish" {
		t.Fatalf("recorded %q", got)
	}
	if strings.Contains(g.cp.Calls(), "logout:full") {
		t.Fatalf("session of the menu ended: %s", g.cp.Calls())
	}

	// A refusal is told, and the menu stays.
	m.typed("\x1b")
	m.expect("2 / 2")
	m.typed("\x1b[A\x1b[A\r")
	m.expect("root@db-01: " + msgDenied)

	// A second connection to the same target, ended by an administrator.
	g.cp.mu.Lock()
	g.cp.grant.Credential.Token = "s.w2"
	g.cp.heartbeat = func() (bool, error) { return true, nil }
	g.cp.mu.Unlock()
	m.typed("\x1b[B\r")
	if r := waitEnd(t, g.cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}
	m.expect("ended by an administrator")

	m.typed("\x03")
	if err := m.sess.Wait(); err != nil {
		t.Fatalf("menu left: %v", err)
	}
	_ = c.Close()
	waitCalls(t, g.cp, "logout:full")
}

func TestMenuEndsWithItsClient(t *testing.T) {
	g := menuGateway(t)
	m, c := openMenu(t, g)
	m.expect("2 / 2")
	m.typed("web\r")
	waitCalls(t, g.cp, "start")
	_ = c.Close()
	if r := waitEnd(t, g.cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
	waitCalls(t, g.cp, "logout:full")
}

func TestMenuEndsWithTheGateway(t *testing.T) {
	g := menuGateway(t)
	m, _ := openMenu(t, g)
	m.expect("2 / 2")
	m.typed("web\r")
	waitCalls(t, g.cp, "start")
	g.stop()
	if r := waitEnd(t, g.cp); r != "gateway_shutdown" {
		t.Fatalf("end %q", r)
	}
}

func TestMenuWaitsForAReviewer(t *testing.T) {
	g := menuGateway(t)
	g.cp.confirm = reviewDenied
	m, _ := openMenu(t, g)
	m.expect("2 / 2")
	m.typed("web\r")
	m.expect(msgConfirmWait)
	m.expect("root@web-01: Connection refused by bob: not now")
}

func TestMenuCancelsAWait(t *testing.T) {
	g := menuGateway(t)
	g.cp.confirm = reviewPending
	m, _ := openMenu(t, g)
	m.expect("2 / 2")
	m.typed("web\r")
	m.expect(msgConfirmWait)
	m.typed("\x03")
	m.expect("Cancelled: root@web-01.")
}

func TestMenuSessionExpired(t *testing.T) {
	g := menuGateway(t)
	m, _ := openMenu(t, g)
	m.expect("2 / 2")
	g.cp.mu.Lock()
	g.cp.expired = true
	g.cp.mu.Unlock()
	m.typed("web\r")
	m.expect(msgMenuExpired)
	if err := m.sess.Wait(); err != nil {
		t.Fatal(err)
	}
}

// Without a terminal, and beside a menu already open, the menu says what to
// do instead.
func TestMenuNeedsATerminal(t *testing.T) {
	g := menuGateway(t)
	key := signer(t)
	g.cp.userKey, g.cp.keyState = key.PublicKey(), "complete"
	for name, run := range map[string]func(*ssh.Session) error{
		"command": func(s *ssh.Session) error { return s.Run("id") },
		"files":   func(s *ssh.Session) error { _ = s.RequestSubsystem("sftp"); return s.Wait() },
		"shell":   func(s *ssh.Session) error { _ = s.Shell(); return s.Wait() },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, err := g.dialKey("alice", nil, key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			s := mustSession(t, c)
			var shown strings.Builder
			s.Stderr = &shown
			done := make(chan struct{})
			go func() { _ = run(s); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("no answer")
			}
			if name != "files" && !strings.Contains(shown.String(), msgMenuUsage) {
				t.Errorf("shown %q", shown.String())
			}
			if strings.Contains(g.cp.Calls(), "authorize") {
				t.Error("connection asked for")
			}
		})
	}
	m, c := openMenu(t, g)
	m.expect("2 / 2")
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "one menu") {
		t.Errorf("second session: %v", err)
	}
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("port forwarding allowed")
	}
}

func TestMenuKeys(t *testing.T) {
	names := func(in string) (out []keyName) {
		for _, k := range menuKeys([]byte(in)) {
			out = append(out, k.name)
		}
		return
	}
	for in, want := range map[string][]keyName{
		"é":              {keyRune},
		"\x1b[A\x1bOB":   {keyUp, keyDown},
		"\x1b[5~\x1b[6~": {keyPageUp, keyPageDown},
		"\x1b[1;5C":      {keyOther},
		"\x1b[C\x1b[D\t": {keyRight, keyLeft, keyTab},
		"\x1b":           {keyClear},
		"\x1b[":          {keyClear, keyRune},
		"\r\x7f\x03":     {keyEnter, keyBackspace, keyQuit},
		"\x00\x01":       nil,
	} {
		if got := names(in); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func TestMenuView(t *testing.T) {
	var items []TargetItem
	for i := range 40 {
		items = append(items, TargetItem{Org: "acme", OrgName: "Acme", Asset: fmt.Sprintf("web-%02d", i), Address: "10.0.0.1", Account: "root", Protocol: "ssh"})
	}
	items = append(items, TargetItem{Org: "beta", OrgName: "Bêta", Asset: "evil\x1b]0;x\x07\u202e" + strings.Repeat("長", 60), Address: "10.0.0.9", Account: "admin", Protocol: "telnet"})
	for i := range items {
		items[i].Platform, items[i].Remarks = "linux", strings.Repeat("rack 長 ", i)
		items[i].Folder = strings.TrimSuffix(strings.Repeat("Paris/", i%12), "/")
	}
	items[40].Folder, items[40].Remarks = "a\x1b]0;x\x07", strings.Repeat("\u202e長", 60)
	v := &menuView{user: "alice"}
	v.load(TargetList{Items: items, Truncated: true})
	for _, size := range [][2]int{{80, 24}, {0, 0}, {30, 5}, {200, 60}} {
		for _, k := range []keyName{keyHome, keyDown, keyPageDown, keyEnd, keyUp, keyRight, keyDown, keyDown, keyLeft,
			keyTab, keyHome, keyRight, keyRight, keyRight, keyEnd, keyUp, keyRight, keyLeft, keyTab} {
			v.key(menuKey{name: k}, size[1])
			out := v.draw(size[0], size[1])
			cols, rows := terminalSize(size[0], size[1])
			if n := strings.Count(out, "\r\n") + 1; n != max(rows, menuFrame+1) {
				t.Fatalf("%v: %d lines", size, n)
			}
			for _, l := range strings.Split(plain(out), "\r\n") {
				if textWidth(l) >= cols {
					t.Fatalf("%v: line of %d columns: %q", size, textWidth(l), l)
				}
			}
			if !v.card && !strings.Contains(plain(out), " > ") {
				t.Fatalf("%v: the chosen line is not shown", size)
			}
			if strings.Contains(out, "\x1b]") || strings.Contains(out, "\u202e") || strings.Contains(out, "\x07") {
				t.Fatalf("control characters of a name reach the terminal")
			}
		}
	}
	for _, r := range "beta adm" {
		v.key(menuKey{r: r}, 24)
	}
	if it, ok := v.selected(); !ok || it.Account != "admin" || v.found != 1 {
		t.Fatalf("search: %v %v", v.rows, it)
	}
	v.key(menuKey{r: 'z'}, 24)
	if _, ok := v.selected(); ok || !strings.Contains(v.draw(80, 24), "No machine matches.") {
		t.Fatal("nothing should match")
	}
	v.load(TargetList{})
	if !strings.Contains(v.draw(80, 24), "No machine is open to you") {
		t.Fatal("empty list not told")
	}
}

func TestMenuFolders(t *testing.T) {
	item := func(org, folder, asset string) TargetItem {
		return TargetItem{Org: org, OrgName: strings.ToUpper(org), Asset: asset, Address: "10.0.0.1", Account: "root", Protocol: "ssh", Folder: folder}
	}
	items := []TargetItem{
		item("acme", "Paris/Prod", "db-01"), item("acme", "", "lonely"), item("acme", "Paris", "web-01"), item("acme", "lyon", "web-02"),
	}
	v := &menuView{user: "alice"}
	v.load(TargetList{Items: items})
	press := func(keys string) (last menuAction) {
		for _, k := range menuKeys([]byte(keys)) {
			last = v.key(k, 24)
		}
		return last
	}
	// shown is the table alone, the chosen row marked.
	shown := func() string {
		var out []string
		for _, l := range strings.Split(plain(v.draw(80, 24)), "\r\n")[5:21] {
			if l = strings.TrimRight(l, " "); l != "" {
				out = append(out, strings.TrimSuffix(strings.TrimRight(strings.Split(l, "10.0.0.1")[0], " "), " "))
			}
		}
		return strings.Join(out, "\n")
	}
	const right, left, down = "\x1b[C", "\x1b[D", "\x1b[B"
	for _, step := range []struct{ name, keys, want string }{
		{"the folders of the chosen machine are open", "\t", "   + lyon (1)\n   - Paris (2)\n     - Prod (1)\n >     db-01\n     web-01\n   lonely"},
		{"up to its folder", left, "   + lyon (1)\n   - Paris (2)\n >   - Prod (1)\n       db-01\n     web-01\n   lonely"},
		{"closed", left, "   + lyon (1)\n   - Paris (2)\n >   + Prod (1)\n     web-01\n   lonely"},
		{"Enter closes and opens", left + "\r\r", "   + lyon (1)\n > - Paris (2)\n     + Prod (1)\n     web-01\n   lonely"},
		{"into it", right + down, "   + lyon (1)\n   - Paris (2)\n     + Prod (1)\n >   web-01\n   lonely"},
		{"a search opens all and goes to a machine", "web", "   - lyon (1)\n >   web-02\n   - Paris (1)\n     web-01"},
		{"back to what was open", "\x1b", " > + lyon (1)\n   - Paris (2)\n     + Prod (1)\n     web-01\n   lonely"},
	} {
		press(step.keys)
		if got := shown(); got != step.want {
			t.Fatalf("%s:\n%s\nwant\n%s", step.name, got, step.want)
		}
	}
	if a := press("\r"); a != menuNothing {
		t.Fatalf("Enter on a folder: %v", a)
	}
	// Back in the list, on the machine chosen in the tree.
	press("\x1b[F\t")
	if it, _ := v.selected(); v.tree || it.Asset != "lonely" {
		t.Fatalf("list on %v", it)
	}

	// Several organizations are the first folders.
	v.load(TargetList{Items: append(items, item("beta", "Paris", "web-03"))})
	press("\t")
	if got, want := shown(), "   - ACME (4)\n     + lyon (1)\n     + Paris (2)\n >   lonely\n   + BETA (1)"; got != want {
		t.Fatalf("organizations:\n%s\nwant\n%s", got, want)
	}
}

func TestMenuCard(t *testing.T) {
	v := &menuView{user: "alice"}
	items := []TargetItem{
		{Org: "acme", OrgName: "Acme", Asset: "db-01", Address: "10.0.0.2", Account: "root", Protocol: "ssh", Platform: "linux", Folder: "Paris/Prod", Remarks: "Rack 3. " + strings.Repeat("Ask before a restart. ", 6)},
		{Org: "acme", OrgName: "Acme", Asset: "switch-01", Address: "10.0.0.3", Account: "admin", Protocol: "telnet"},
	}
	v.load(TargetList{Items: items})
	if out := plain(v.draw(100, 24)); !strings.Contains(out, "PLATFORM") || !strings.Contains(out, "Rack 3.") {
		t.Fatalf("list: %s", out)
	}
	if out := plain(v.draw(60, 24)); strings.Contains(out, "REMARKS") || !strings.Contains(out, "PLATFORM") {
		t.Fatalf("narrow list: %s", out)
	}
	v.key(menuKey{name: keyRight}, 24)
	out := plain(v.draw(80, 24))
	for _, want := range []string{"db-01", "10.0.0.2", "SSH", "linux", "Acme", "Paris / Prod", "alice#root@db-01", "Remarks        Rack 3."} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %s", want, out)
		}
	}
	if n := strings.Count(strings.Join(strings.Fields(out), " "), "Ask before a restart."); n != 6 {
		t.Errorf("remarks cut: %s", out)
	}
	// Letters do not search a list that is not shown.
	v.key(menuKey{r: 'z'}, 24)
	v.key(menuKey{name: keyDown}, 24)
	if out := plain(v.draw(80, 24)); !strings.Contains(out, "Telnet") || strings.Contains(out, "Remarks") {
		t.Errorf("next machine: %s", out)
	}
	if a := v.key(menuKey{name: keyEnter}, 24); a != menuOpen {
		t.Errorf("Enter: %v", a)
	}
	// Refreshed: still on it with what changed, closed when it is gone.
	items[1].Remarks = "moved"
	v.load(TargetList{Items: items})
	if out := plain(v.draw(80, 24)); !strings.Contains(out, "moved") {
		t.Errorf("refreshed: %s", out)
	}
	v.load(TargetList{Items: items[:1]})
	if v.card {
		t.Error("details of a machine that is gone")
	}
	for in, want := range map[string][]string{
		"": {""}, "ab cd": {"ab cd"}, "ab cde": {"ab", "cde"}, "abcdefg": {"abcde", "fg"}, "abcde fg": {"abcde", "fg"}, "長長長": {"長長", "長"},
	} {
		if got := wrap(in, 5); !slices.Equal(got, want) {
			t.Errorf("wrap %q: %q", in, got)
		}
	}
}

// plain removes the sequences draw writes.
func plain(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			for i += 2; s[i] < 0x40 || s[i] > 0x7e; i++ {
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
