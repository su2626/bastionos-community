// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Lines typed ahead: before the terminal answered the previous Enter, or
// while a command runs. The displays below were captured from bash 5.2
// and dash in a pty.

// screenRun plays keys and displays in the order given: "<" is what the
// user typed, ">" what the terminal displayed.
func screenRun(t *lineScreen, script ...string) []string {
	var lines []string
	for _, s := range script {
		switch s[0] {
		case '<':
			t.Input([]byte(s[1:]))
		case '>':
			lines = append(lines, t.Output([]byte(s[1:]))...)
		}
	}
	return lines
}

// Keys typed before the terminal answered Enter belong to the next line,
// not to the one Enter ends (the cause of the unstable terminal tests).
func TestLineScreenKeysBeforeTheAnswer(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	got := screenRun(&s, ">$ ", "<true", ">true", "<\r", "<echo x")
	if !s.Unseen() || !s.Unanswered() {
		t.Fatal("keys typed before the answer are not seen as typed ahead")
	}
	if _, ok := s.Candidate(); ok {
		t.Fatal("a line typed ahead is read from a display that does not show it")
	}
	got = append(got, screenRun(&s, ">\r\n", ">$ echo x")...)
	if !reflect.DeepEqual(got, []string{"true"}) {
		t.Fatalf("lines %q", got)
	}
	if line, ok := s.Candidate(); !ok || !strings.HasSuffix(line, "echo x") || s.Keys() != "echo x" {
		t.Fatalf("the line typed ahead: %q %v, keys %q", line, ok, s.Keys())
	}
}

// bash: a line typed while a command runs is read by bash once the command
// ends. It is checked when Enter is pressed (Typeahead) and recorded when
// bash runs it.
func TestLineScreenBashTypedDuringACommand(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	got := screenRun(&s, ">\x1b[?2004h$ ", "<sleep 1", ">sleep 1", "<\r", ">\r\n\x1b[?2004l\r",
		"<echo hi", ">echo hi")
	if line, ok := s.Typeahead(); !ok || line != "echo hi" {
		t.Fatalf("typeahead %q %v", line, ok)
	}
	got = append(got, screenRun(&s, "<\r", ">\r\n",
		">\x1b[?2004h$ echo hi\r\n\x1b[?2004l\rhi\r\n\x1b[?2004h$ ")...)
	if want := []string{"sleep 1", "echo hi"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// bash: keys typed while a command runs, without Enter, start the line
// bash reads next: the line is checked whole, not from where the user
// went on typing at the prompt.
func TestLineScreenBashLineStartedDuringACommand(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	screenRun(&s, ">\x1b[?2004h$ ", "<sleep 1\r", ">sleep 1\r\n\x1b[?2004l\r", "<echo re", ">echo re",
		">\x1b[?2004h$ echo re", "<boot", ">boot")
	if line, ok := s.Candidate(); !ok || line != "echo reboot" {
		t.Fatalf("candidate %q %v", line, ok)
	}
}

// bash: a line typed without echo while a command runs, which bash then
// reads, is recorded when bash runs it.
func TestLineScreenBashBlindTypeahead(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	got := screenRun(&s, ">\x1b[?2004h$ ", "<stty -echo; sleep 1; stty echo\r", ">stty -echo; sleep 1; stty echo\r\n\x1b[?2004l\r",
		"<id\r", ">\x1b[?2004h$ id\r\n\x1b[?2004l\ruid=0(root)\r\n\x1b[?2004h$ ")
	if want := []string{"stty -echo; sleep 1; stty echo", "id"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
	// A password a program read is never recorded, even when the user
	// then interrupts a line at the prompt.
	got = screenRun(&s, "<sudo id\r", ">sudo id\r\n\x1b[?2004l\r[sudo] password for u: ", "<hunter2\r",
		">\r\nuid=0(root)\r\n\x1b[?2004h$ ", "<echo y\x03", ">echo y^C\x1b[?2004l\r\x1b[?2004h\x1b[?2004l\r\r\n\x1b[?2004h$ ")
	if want := []string{"sudo id"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// dash prints its prompt after the keys typed while a command ran: the
// display splits the line, the keys do not.
func TestLineScreenDashLineStartedDuringACommand(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	screenRun(&s, ">$ ", "<sleep 1\r", ">sleep 1\r\n", "<echo re", ">echo re", ">$ ", "<boot", ">boot")
	if line, _ := s.Candidate(); line != "echo re$ boot" || s.Keys() != "echo reboot" {
		t.Fatalf("candidate %q, keys %q", line, s.Keys())
	}
}

func TestKeyLine(t *testing.T) {
	cases := []struct{ in, want string }{
		{"reboot", "reboot"},
		{"rebx\x7foot", "reboot"},
		{"rm -rf /\x15reboot", "reboot"},
		{"echo foo\x17reboot", "echo reboot"},
		{"re\x1b[Dboot\x1bOA", "reboot"},
		{"\x1b[200~reboot\x1b[201~", "reboot"},
		{"été\x7f", "ét"},
	}
	for _, c := range cases {
		var k keyLine
		for i := range len(c.in) {
			k.add(c.in[i])
		}
		if got := k.String(); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// slowShell is a target without a line editor (dash) whose answers reach
// the gateway late, in several pieces, as over a slow network.
type slowShell struct {
	mu   sync.Mutex
	line []byte
	ran  []string
	log  *commandLog
	wg   sync.WaitGroup
}

func (sh *slowShell) Write(p []byte) (int, error) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	var echo []string
	cur := ""
	for _, b := range p {
		switch b {
		case '\r':
			echo = append(echo, cur+"\r\n")
			cur = ""
			if l := string(sh.line); l != "" {
				sh.ran = append(sh.ran, l)
			}
			sh.line = sh.line[:0]
			echo = append(echo, "$ ")
		case 0x15:
			sh.line = sh.line[:0]
		default:
			sh.line = append(sh.line, b)
			cur += string(b)
		}
	}
	if cur != "" {
		echo = append(echo, cur)
	}
	sh.wg.Add(1)
	go func() {
		defer sh.wg.Done()
		for _, e := range echo {
			time.Sleep(30 * time.Millisecond)
			_ = sh.log.Output([]byte(e))
		}
	}()
	return len(p), nil
}

// A line typed in a later write than the previous Enter, before the
// target answered it, is checked: it waits for the answer.
func TestCommandPoliciesTypedAheadAcrossWrites(t *testing.T) {
	set, err := cmdpolicy.Compile([]cmdpolicy.Rule{{ID: "p", Name: "No reboot", Version: 1, Priority: 1,
		Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchContains, Patterns: []string{"reboot"}}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	l := newCommandLog(1, func(it CommandItem) error {
		mu.Lock()
		defer mu.Unlock()
		a := ""
		if it.Policy != nil {
			a = ":" + it.Policy.Action
		}
		seen = append(seen, it.Command+a)
		return nil
	}, set)
	var told bytes.Buffer
	l.notify = func(m string) { told.WriteString(m) }
	l.Terminal(80)
	sh := &slowShell{log: l}
	_ = l.Output([]byte("$ "))
	if err := l.Typed(sh, []byte("true\r")); err != nil {
		t.Fatal(err)
	}
	if err := l.Typed(sh, []byte("reboot\r")); err != nil {
		t.Fatal(err)
	}
	sh.wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if !reflect.DeepEqual(sh.ran, []string{"true"}) {
		t.Fatalf("the target ran %q", sh.ran)
	}
	if want := []string{"true", "reboot:deny"}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("recorded %q, want %q", seen, want)
	}
	if !strings.Contains(told.String(), `"No reboot"`) {
		t.Fatalf("told %q", told.String())
	}
}

// bash: a line a review policy held, entered while a command ran and
// approved, is recorded with its policy and review when bash runs it.
func TestCommandPoliciesTypedDuringACommandKeepsItsReview(t *testing.T) {
	set, err := cmdpolicy.Compile([]cmdpolicy.Rule{{ID: "r", Name: "Restarts", Version: 1, Priority: 1,
		Action: cmdpolicy.ActionReview, Match: cmdpolicy.MatchContains, Patterns: []string{"restart"}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []CommandItem
	l := newCommandLog(1, func(it CommandItem) error { got = append(got, it); return nil }, set)
	l.hold = func(CommandItem) (ReviewState, error) {
		return ReviewState{ID: "rv-1", Status: reviewApproved, Reviewer: "carol"}, nil
	}
	l.Terminal(80)
	dst := writerFunc(func(p []byte) (int, error) { return len(p), nil })
	out := func(s string) {
		if err := l.Output([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	out("\x1b[?2004h$ ")
	l.Input([]byte("sleep 1"))
	out("sleep 1")
	l.Input([]byte("\r"))
	out("\r\n\x1b[?2004l\r")
	l.Input([]byte("systemctl restart nginx"))
	out("systemctl restart nginx")
	if err := l.Typed(dst, []byte("\r")); err != nil {
		t.Fatal(err)
	}
	out("\r\n")
	out("\x1b[?2004h$ systemctl restart nginx\r\n\x1b[?2004l\r")
	last := got[len(got)-1]
	if last.Command != "systemctl restart nginx" || last.ReviewID != "rv-1" || last.Policy == nil || last.Policy.Action != "review" {
		t.Fatalf("recorded %+v (policy %+v)", last, last.Policy)
	}
}
