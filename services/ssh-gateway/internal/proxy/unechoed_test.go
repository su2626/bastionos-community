// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Lines typed without echo (after `stty -echo`, or at a password prompt):
// policies check the keys, and the text is never recorded.

type unechoedRun struct {
	t        *testing.T
	l        *commandLog
	dst      bytes.Buffer
	recorded []CommandItem
	told     strings.Builder
}

func newUnechoedRun(t *testing.T, rules ...cmdpolicy.Rule) *unechoedRun {
	t.Helper()
	set, err := cmdpolicy.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	r := &unechoedRun{t: t}
	r.l = newCommandLog(1, func(it CommandItem) error { r.recorded = append(r.recorded, it); return nil }, set)
	r.l.notify = func(m string) { r.told.WriteString(m) }
	r.l.warn = func(m string, args ...any) { r.told.WriteString(m + fmt.Sprint(args...)) }
	r.l.Terminal(80)
	return r
}

func (r *unechoedRun) out(s string) {
	r.t.Helper()
	if err := r.l.Output([]byte(s)); err != nil {
		r.t.Fatal(err)
	}
}

// echoed types a line the terminal displays, then Enter.
func (r *unechoedRun) echoed(line, answer string) {
	r.t.Helper()
	r.l.Input([]byte(line))
	r.out(line)
	if err := r.l.Typed(&r.dst, []byte("\r")); err != nil {
		r.t.Fatal(err)
	}
	r.out(answer)
	r.dst.Reset()
}

// nowhere fails when secret is in anything recorded, told or logged.
func (r *unechoedRun) nowhere(secret string) {
	r.t.Helper()
	for _, it := range r.recorded {
		if strings.Contains(fmt.Sprintf("%+v %+v", it, it.Policy), secret) {
			r.t.Fatalf("%q is recorded: %+v", secret, it)
		}
	}
	if strings.Contains(r.told.String(), secret) {
		r.t.Fatalf("%q is told or logged: %q", secret, r.told.String())
	}
}

// refused checks that the last line was cleared, not run, and recorded
// as rule refused it, without its text.
func (r *unechoedRun) refused(clear byte, rule, action string) {
	r.t.Helper()
	if got := r.dst.Bytes(); len(got) == 0 || got[len(got)-1] != clear || bytes.ContainsAny(got, "\r\n") {
		r.t.Fatalf("the target got %q", got)
	}
	if len(r.recorded) == 0 {
		r.t.Fatal("nothing recorded")
	}
	last := r.recorded[len(r.recorded)-1]
	if last.Command != unechoedLine || last.Policy == nil || last.Policy.Name != rule || last.Policy.Action != action {
		r.t.Fatalf("recorded %+v (policy %+v)", last, last.Policy)
	}
	if !strings.Contains(r.told.String(), fmt.Sprintf("%q", rule)) {
		r.t.Fatalf("told %q", r.told.String())
	}
}

var (
	noShutdown = cmdpolicy.Rule{ID: "x", Name: "No shutdown", Version: 1, Priority: 10,
		Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchContains, Patterns: []string{"shutdown"}, IgnoreCase: true}
	allowSome = cmdpolicy.Rule{ID: "a", Name: "Allowed", Version: 1, Priority: 1,
		Action: cmdpolicy.ActionAllow, Match: cmdpolicy.MatchRegex, Patterns: []string{`^(sudo|ls|stty)\b`}}
	denyRest = cmdpolicy.Rule{ID: "d", Name: "Only the allowed commands", Version: 1, Priority: 2,
		Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`.`}}
)

// The second-wave finding, reversed: without a line editor, a denied line
// the terminal does not echo is refused, and recorded without its text.
func TestCommandPoliciesLineTypedWithoutEcho(t *testing.T) {
	r := newUnechoedRun(t, noShutdown)
	if err := r.l.Typed(&r.dst, []byte("shutdown now\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "shutdown now\x15" {
		t.Fatalf("the target got %q", got)
	}
	r.refused(0x15, "No shutdown", "deny")
	r.nowhere("shutdown now")

	// A line that no rule refuses passes and is not recorded.
	r.dst.Reset()
	n := len(r.recorded)
	if err := r.l.Typed(&r.dst, []byte("s3cret-Pass\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "s3cret-Pass\r" || len(r.recorded) != n {
		t.Fatalf("the target got %q, recorded %+v", got, r.recorded[n:])
	}
	r.nowhere("s3cret-Pass")
}

// bash after `stty -echo`: each line is checked, deny and review alike.
func TestCommandPoliciesBashWithoutEcho(t *testing.T) {
	review := cmdpolicy.Rule{ID: "r", Name: "Restarts", Version: 1, Priority: 20,
		Action: cmdpolicy.ActionReview, Match: cmdpolicy.MatchContains, Patterns: []string{"restart"}}
	r := newUnechoedRun(t, noShutdown, review)
	r.l.hold = func(CommandItem) (ReviewState, error) {
		t.Fatal("a line typed without echo was sent to a review")
		return ReviewState{}, nil
	}
	r.out("\x1b[?2004h$ ")
	r.echoed("stty -echo", "\r\n\x1b[?2004l\r\x1b[?2004h$ ")
	if err := r.l.Typed(&r.dst, []byte("shutdown now\r")); err != nil {
		t.Fatal(err)
	}
	r.refused(0x03, "No shutdown", "deny")
	r.dst.Reset()
	r.out("^C\r\n\x1b[?2004l\r\x1b[?2004h$ ")
	if err := r.l.Typed(&r.dst, []byte("systemctl restart nginx\r")); err != nil {
		t.Fatal(err)
	}
	r.refused(0x03, "Restarts", "review")
	r.nowhere("shutdown now")
	r.nowhere("systemctl restart")
}

// A password typed at sudo's prompt passes a deny rule it does not
// match, and is recorded nowhere; a second attempt is a line of its own.
func TestCommandPoliciesPasswordWithoutEcho(t *testing.T) {
	r := newUnechoedRun(t, noShutdown)
	r.out("\x1b[?2004h$ ")
	r.echoed("sudo id", "\r\n\x1b[?2004l\r[sudo] password for u: ")
	n := len(r.recorded)
	if err := r.l.Typed(&r.dst, []byte("shut\r")); err != nil {
		t.Fatal(err)
	}
	r.out("\r\nSorry, try again.\r\n[sudo] password for u: ")
	if err := r.l.Typed(&r.dst, []byte("down-hunter2\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "shut\rdown-hunter2\r" {
		t.Fatalf("the target got %q", got)
	}
	r.out("\r\nuid=0(root)\r\n\x1b[?2004h$ ")
	if len(r.recorded) != n {
		t.Fatalf("recorded %+v", r.recorded[n:])
	}
	r.nowhere("hunter2")
	r.nowhere("shut")

	// A password that a deny rule matches is refused, and not recorded.
	r.echoed("sudo id", "\r\n\x1b[?2004l\r[sudo] password for u: ")
	if err := r.l.Typed(&r.dst, []byte("my-shutdown-pw\r")); err != nil {
		t.Fatal(err)
	}
	r.refused(0x15, "No shutdown", "deny")
	r.nowhere("my-shutdown-pw")
}

// An allow list (allow rules, then a rule that denies the rest): a
// password at a program's prompt passes, a line typed without echo at
// bash's prompt is refused, and without a line editor it passes, as
// nothing tells it from a password.
func TestCommandPoliciesAllowListWithoutEcho(t *testing.T) {
	r := newUnechoedRun(t, allowSome, denyRest)
	r.out("\x1b[?2004h$ ")
	r.echoed("sudo ls", "\r\n\x1b[?2004l\r[sudo] password for u: ")
	n := len(r.recorded)
	if err := r.l.Typed(&r.dst, []byte("hunter2\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "hunter2\r" || len(r.recorded) != n {
		t.Fatalf("the target got %q, recorded %+v", got, r.recorded[n:])
	}
	r.out("\r\nfile\r\n\x1b[?2004h$ ")
	r.echoed("stty -echo", "\r\n\x1b[?2004l\r\x1b[?2004h$ ")
	if err := r.l.Typed(&r.dst, []byte("id\r")); err != nil {
		t.Fatal(err)
	}
	r.refused(0x03, "Only the allowed commands", "deny")
	r.dst.Reset()
	r.out("^C\r\n\x1b[?2004l\r\x1b[?2004h$ ")
	if err := r.l.Typed(&r.dst, []byte("ls -l\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "ls -l\r" {
		t.Fatalf("the target got %q", got)
	}
	r.nowhere("hunter2")

	d := newUnechoedRun(t, allowSome, denyRest)
	d.out("$ ")
	if err := d.l.Typed(&d.dst, []byte("hunter2\r")); err != nil {
		t.Fatal(err)
	}
	if got := d.dst.String(); got != "hunter2\r" || len(d.recorded) != 0 {
		t.Fatalf("the target got %q, recorded %+v", got, d.recorded)
	}
}

// An allow rule that an unrelated line would match does not change what
// the last rule of an allow list is: a password at a program's prompt
// still passes it, and is recorded nowhere.
func TestCommandPoliciesAllowListPasswordWithOtherAllowRules(t *testing.T) {
	tool := cmdpolicy.Rule{ID: "b", Name: "Tooling", Version: 1, Priority: 1,
		Action: cmdpolicy.ActionAllow, Match: cmdpolicy.MatchContains, Patterns: []string{"bastionos", "zq", "a"}}
	some, rest := allowSome, denyRest
	some.Priority, rest.Priority = 2, 3
	r := newUnechoedRun(t, tool, some, rest)
	r.out("\x1b[?2004h$ ")
	r.echoed("sudo ls", "\r\n\x1b[?2004l\r[sudo] password for u: ")
	n := len(r.recorded)
	if err := r.l.Typed(&r.dst, []byte("hunter2\r")); err != nil {
		t.Fatal(err)
	}
	if got := r.dst.String(); got != "hunter2\r" || len(r.recorded) != n {
		t.Fatalf("the target got %q, recorded %+v", got, r.recorded[n:])
	}
	r.nowhere("hunter2")
	if refusesAnything(noShutdown) || !refusesAnything(denyRest) {
		t.Fatal("refusesAnything")
	}
}
