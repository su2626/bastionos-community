// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// commandsSeen formats the reported commands as "source:command[:exit]".
func commandsSeen(items []CommandItem) string {
	var out []string
	for _, it := range items {
		s := it.Source + ":" + it.Command
		if it.Redacted {
			s += ":redacted"
		}
		if it.ExitStatus != nil {
			s += fmt.Sprintf(":exit=%d", *it.ExitStatus)
		}
		if it.Policy != nil {
			s += ":" + it.Policy.Action + "=" + it.Policy.Name
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func TestCommandsAreReported(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	// A command: reported before it runs, then its exit status.
	var exit *ssh.ExitError
	if err := mustSession(t, c).Run("uptime"); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("exit: %v", err)
	}
	got := g.cp.Commanded()
	if s := commandsSeen(got); s != "exec:uptime,exec:uptime:exit=3" {
		t.Fatalf("commands %s", s)
	}
	if got[0].ID != got[1].ID || got[0].Channel != 1 || got[1].EndedAt == nil {
		t.Fatalf("exit status reported apart from its command: %+v", got)
	}

	// Lines entered at a terminal (the target echoes them back, as a
	// terminal does), with a secret redacted.
	sh := mustSession(t, c)
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var echoed syncBuffer
	sh.Stdout = &echoed
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	// One line at a time, as typed: without a line editor, a line typed
	// before the previous one was displayed is not followed.
	for i, line := range []string{"ls -la\n", "export DB_PASSWORD=hunter2\n"} {
		_, _ = in.Write([]byte(line))
		waitFor(t, func() bool { return len(g.cp.Commanded()) == 3+i })
	}
	_ = in.Close()
	if err := sh.Wait(); err != nil {
		t.Fatal(err)
	}
	want := "exec:uptime,exec:uptime:exit=3,terminal:ls -la,terminal:export DB_PASSWORD=***:redacted"
	if s := commandsSeen(g.cp.Commanded()); s != want {
		t.Fatalf("commands\n got %s\nwant %s", s, want)
	}
	if !strings.Contains(echoed.String(), "hunter2") {
		t.Fatalf("the user's terminal is not changed: %q", echoed.String())
	}

	// Without a terminal, what the user sends is not followed.
	plain := mustSession(t, c)
	plain.Stdin = strings.NewReader("whoami\n")
	_ = plain.Shell()
	_ = plain.Wait()
	if s := commandsSeen(g.cp.Commanded()); s != want {
		t.Fatalf("input without a terminal followed: %s", s)
	}
}

func TestCommandReportFailureEndsTheChannel(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	g.cp.mu.Lock()
	g.cp.commandErrors = true
	g.cp.mu.Unlock()

	// A command that cannot be recorded does not run.
	out, err := mustSession(t, c).Output("uptime")
	if err == nil || strings.Contains(string(out), "ran:") {
		t.Fatalf("an unrecorded command ran: %q %v", out, err)
	}

	// A line that cannot be recorded never runs (ADR-0097): its Enter is
	// not passed on to the target, and the channel ends. What was typed
	// before it was echoed, as at any terminal.
	sh := mustSession(t, c)
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var echoed syncBuffer
	sh.Stdout = &echoed
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = in.Write([]byte("rm -rf /tmp/x\nafter\n"))
	done := make(chan struct{})
	go func() { _ = sh.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the channel did not end")
	}
	if strings.ContainsAny(echoed.String(), "\r\n") || strings.Contains(echoed.String(), "after") {
		t.Fatalf("the line reached the target without its record: %q", echoed.String())
	}
}

// syncBuffer is a buffer written and read by different goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestRedactCommand(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ls -la", "ls -la"},
		{"export DB_PASSWORD=hunter2", "export DB_PASSWORD=***"},
		{"TOKEN='a b c' ./run", "TOKEN=*** ./run"},
		{"aws_secret_access_key=xyz aws s3 ls", "aws_secret_access_key=*** aws s3 ls"},
		{"app --password hunter2 --user bob", "app --password *** --user bob"},
		{"app --token=abc", "app --token=***"},
		{"mysql -u root -phunter2 db", "mysql -u root -p*** db"},
		{"mkdir -p /tmp/x", "mkdir -p /tmp/x"},
		{"ssh -p 2222 host", "ssh -p 2222 host"},
		{"sshpass -p hunter2 ssh host", "sshpass -p *** ssh host"},
		// Built here so that secret scanners do not take the example for a leak.
		{"curl -u " + "bob:hunter2 https://x", "curl -u *** https://x"},
		{"curl --user " + "'bob:two words' https://x", "curl --user *** https://x"},
		// Quoted values with spaces are redacted whole.
		{"mysql -p' two words' db", "mysql -p*** db"},
		{`mysql -p"two \" words" db`, "mysql -p*** db"},
		{"sshpass -p 'two words' ssh host", "sshpass -p *** ssh host"},
		{"app --password='two words' --x", "app --password=*** --x"},
		{`PASS=a\ b"c d"e run`, "PASS=*** run"},
		{"mysql -p'unclosed and more", "mysql -p***"},
		{"git clone https://bob:hunter2@git.example/r.git", "git clone https://bob:***@git.example/r.git"},
		{`curl -H "Authorization: Bearer abc.def" https://x`, `curl -H "Authorization: Bearer ***" https://x`},
		{"passwd bob", "passwd bob"},
	}
	for _, c := range cases {
		got, redacted := redactCommand(c.in)
		if got != c.want || redacted != (c.in != c.want) {
			t.Errorf("redact(%q) = %q, %v; want %q", c.in, got, redacted, c.want)
		}
	}
	if s, cut := truncateUTF8(strings.Repeat("é", 3000), maxCommandBytes); !cut || len(s) > maxCommandBytes || !strings.HasSuffix(s, "é") {
		t.Fatalf("truncate: %d %v", len(s), cut)
	}
}

func policyGrant(t *testing.T) Grant {
	g := grantFor(t, targetServer(t, signer(t)))
	g.CommandPolicies = []cmdpolicy.Rule{
		{ID: "p-reboot", Name: "No reboot", Version: 2, Priority: 100, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchExact,
			Patterns: []string{"reboot"}, IgnoreCase: true},
		{ID: "p-uptime", Name: "Watch uptime", Version: 1, Priority: 50, Action: cmdpolicy.ActionAlert, Match: cmdpolicy.MatchContains,
			Patterns: []string{"uptime"}, IgnoreCase: true},
	}
	return g
}

// TestCommandPoliciesOnExec: a refused command never reaches the target;
// an alert runs and is flagged; a shell without a terminal is refused.
func TestCommandPoliciesOnExec(t *testing.T) {
	g := startGateway(t, policyGrant(t))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	s := mustSession(t, c)
	var stdout, stderr syncBuffer
	s.Stdout, s.Stderr = &stdout, &stderr
	var exit *ssh.ExitError
	if err := s.Run("sudo reboot"); !errors.As(err, &exit) || exit.ExitStatus() != 126 {
		t.Fatalf("refused command: %v", err)
	}
	if strings.Contains(stdout.String(), "ran:") || !strings.Contains(stderr.String(), `policy "No reboot"`) {
		t.Fatalf("refused command: stdout %q stderr %q", stdout.String(), stderr.String())
	}
	if err := mustSession(t, c).Run("uptime"); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("alerted command: %v", err)
	}
	want := "exec:sudo reboot:deny=No reboot,exec:uptime:alert=Watch uptime,exec:uptime:exit=3:alert=Watch uptime"
	if got := commandsSeen(g.cp.Commanded()); got != want {
		t.Fatalf("commands\n got %s\nwant %s", got, want)
	}
	if p := g.cp.Commanded()[0].Policy; p.ID != "p-reboot" || p.Version != 2 {
		t.Fatalf("policy reference: %+v", p)
	}

	plain := mustSession(t, c)
	plain.Stdin = strings.NewReader("reboot\n")
	stderr = syncBuffer{}
	plain.Stderr = &stderr
	if err := plain.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := plain.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 126 || !strings.Contains(stderr.String(), "without a terminal") {
		t.Fatalf("shell without a terminal: %v %q", err, stderr.String())
	}
}

// TestCommandPoliciesOnTerminal: a refused line is cleared on the target
// before Enter reaches it, even typed ahead in one write.
func TestCommandPoliciesOnTerminal(t *testing.T) {
	g := startGateway(t, policyGrant(t))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sh := mustSession(t, c)
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var echoed syncBuffer
	sh.Stdout = &echoed
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = in.Write([]byte("ls\n"))
	waitFor(t, func() bool { return len(g.cp.Commanded()) == 1 })
	// Typed ahead in one write: the second line waits for the first's
	// answer, and is refused.
	_, _ = in.Write([]byte("uptime\nreboot\nnever\n"))
	waitFor(t, func() bool { return len(g.cp.Commanded()) == 3 })
	waitFor(t, func() bool { return strings.Contains(echoed.String(), "\x15") })
	want := "terminal:ls,terminal:uptime:alert=Watch uptime,terminal:reboot:deny=No reboot"
	if got := commandsSeen(g.cp.Commanded()); got != want {
		t.Fatalf("commands\n got %s\nwant %s", got, want)
	}
	out := echoed.String()
	// The target got the line without its Enter, then Ctrl-U; the rest of
	// the write was dropped; the user was told.
	if !strings.Contains(out, "reboot\r\ncommand refused") || !strings.HasSuffix(out, "\x15") || strings.Contains(out, "reboot\n") || strings.Contains(out, "never") ||
		!strings.Contains(out, `refused by the BastionOS policy "No reboot"`) {
		t.Fatalf("terminal: %q", out)
	}
	// The session goes on.
	_, _ = in.Write([]byte("date\n"))
	waitFor(t, func() bool { return len(g.cp.Commanded()) == 4 })
	if got := commandsSeen(g.cp.Commanded()[3:]); got != "terminal:date" {
		t.Fatalf("after a refusal: %s", got)
	}
	_ = in.Close()
	_ = sh.Wait()
}

// TestCommandPoliciesUnreadable: a grant whose policies the gateway cannot
// compile is refused, never relayed without them.
func TestCommandPoliciesUnreadable(t *testing.T) {
	grant := policyGrant(t)
	grant.CommandPolicies[0].Patterns = []string{"(unclosed"}
	grant.CommandPolicies[0].Match = cmdpolicy.MatchRegex
	g := startGateway(t, grant)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	out, err := mustSession(t, c).CombinedOutput("ls")
	if err == nil || strings.Contains(string(out), "ran:") {
		t.Fatalf("relayed without its policies: %q %v", out, err)
	}
	if r := waitEnd(t, g.cp); r != "failed:command_policy_invalid" {
		t.Fatalf("end reason %q", r)
	}
}

// A line typed at a terminal is recorded when Enter accepts it, before
// Enter reaches the target, even without command policies (ADR-0097); the
// end of the same line is not reported again.
func TestTerminalLineRecordedBeforeEnter(t *testing.T) {
	var got []string
	var sent bytes.Buffer
	l := newCommandLog(1, func(it CommandItem) error {
		if strings.ContainsRune(sent.String(), '\r') {
			t.Errorf("%q recorded after Enter reached the target", it.Command)
		}
		got = append(got, it.Command)
		return nil
	}, nil)
	l.Terminal(80)
	if err := l.Output([]byte("$ ")); err != nil {
		t.Fatal(err)
	}
	dst := writerFunc(func(p []byte) (int, error) {
		sent.Write(p)
		// The target echoes; the echo of Enter ends the line.
		return len(p), l.Output(bytes.ReplaceAll(p, []byte("\r"), []byte("\r\n")))
	})
	if err := l.Typed(dst, []byte("touch /tmp/x\r")); err != nil {
		t.Fatal(err)
	}
	if err := l.Output([]byte("$ ")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "touch /tmp/x" {
		t.Fatalf("reported %q", got)
	}

	// A line that cannot be recorded: Enter never reaches the target.
	sent.Reset()
	l.report = func(CommandItem) error { return errors.New("control plane unreachable") }
	if err := l.Typed(dst, []byte("rm -rf /srv\r")); !errors.Is(err, errCommandReport) {
		t.Fatalf("typed: %v", err)
	}
	if strings.ContainsRune(sent.String(), '\r') {
		t.Fatalf("Enter sent without its record: %q", sent.String())
	}
}

// A bracketed paste the user opens and never closes, toward a target that
// does not read lines in bracketed paste mode, leaves every following
// Enter checked and recorded (PT3-SSH-01).
func TestCommandPoliciesUnclosedPaste(t *testing.T) {
	g := startGateway(t, policyGrant(t))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sh := mustSession(t, c)
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var echoed syncBuffer
	sh.Stdout = &echoed
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = in.Write([]byte("\x1b[200~\r"))
	_, _ = in.Write([]byte("reboot\n"))
	waitFor(t, func() bool { return strings.Contains(echoed.String(), "command refused") })
	denied := false
	for _, it := range g.cp.Commanded() {
		if it.Policy != nil && it.Policy.Action == "deny" && strings.Contains(it.Command, "reboot") {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("reboot not recorded as denied: %+v", g.cp.Commanded())
	}
	_ = in.Close()
	_ = sh.Wait()
}
