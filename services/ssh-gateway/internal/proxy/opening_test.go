// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Output that ends a row while the user types (the messages of a login,
// a background job) does not make the gateway forget what was typed.

var noTouch = cmdpolicy.Rule{ID: "t", Name: "No touch", Version: 1, Priority: 10,
	Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^touch /tmp/zz`}}

// play follows script as screenRun does; a final Enter goes through the
// checks. It returns what the target got for that Enter.
func (r *unechoedRun) play(script ...string) string {
	r.t.Helper()
	for _, s := range script {
		if s[0] == '<' {
			r.l.Input([]byte(s[1:]))
		} else {
			r.out(s[1:])
		}
	}
	r.dst.Reset()
	if err := r.l.Typed(&r.dst, []byte("\r")); err != nil {
		r.t.Fatal(err)
	}
	return r.dst.String()
}

func (r *unechoedRun) commands() []string {
	var out []string
	for _, it := range r.recorded {
		out = append(out, it.Command)
	}
	return out
}

func TestCommandPoliciesLineCutByOutput(t *testing.T) {
	const cmd = "touch /tmp/zz1"
	cases := map[string][]string{
		"typed before the login messages":      {"<" + cmd, ">Welcome\r\n", ">Last login: today\r\n"},
		"echoed, then the login messages":      {"<" + cmd, ">" + cmd, ">Welcome\r\n", ">Last login: today\r\n"},
		"echoed after the login messages":      {"<" + cmd, ">Welcome\r\n" + cmd},
		"echoed among the login messages":      {"<" + cmd, ">Welc" + cmd + "ome\r\nLast login"},
		"in two parts":                         {"<touch /t", ">touch /t", ">Welcome\r\n", "<mp/zz1", ">mp/zz1"},
		"then bash displays its prompt":        {"<" + cmd, ">" + cmd + "\r\n", ">\x1b[?2004h", ">u@h:~$ " + cmd},
		"then bash, the line ended at it":      {"<touch /t", ">Welcome\r\n", ">\x1b[?2004hu@h:~$ touch /t", "<mp/zz1", ">mp/zz1"},
		"bash, while a command displays lines": {">\x1b[?2004h$ ", "<sleep 1\r", ">sleep 1\r\n\x1b[?2004l\r", "<touch /t", ">touch /t", ">x\r\n", ">\x1b[?2004h$ touch /t", "<mp/zz1", ">mp/zz1"},
		"bash, Enter while a command runs":     {">\x1b[?2004h$ ", "<sleep 1\r", ">sleep 1\r\n\x1b[?2004l\r", "<" + cmd, ">" + cmd, ">x\r\n"},
		"dash, a background job displays":      {">$ ", "<touch /t", ">touch /t", ">x\r\n", "<mp/zz1", ">mp/zz1"},
	}
	for name, script := range cases {
		t.Run(name, func(t *testing.T) {
			r := newUnechoedRun(t, noTouch)
			if got := r.play(script...); got != "\x15" && got != "\x03" {
				t.Fatalf("the target got %q, recorded %q", got, r.commands())
			}
			if last := r.recorded[len(r.recorded)-1]; last.Policy == nil || last.Policy.Name != "No touch" {
				t.Fatalf("recorded %+v", last)
			}
		})
	}
}

// A line cut by output runs when no rule refuses it, an allow list
// included, and is recorded once.
func TestCommandLineCutByOutputIsRecorded(t *testing.T) {
	cases := map[string]struct {
		script []string
		after  string
		want   []string
	}{
		"echoed, then the login messages": {[]string{"<ls -l", ">ls -l", ">Welcome\r\n"},
			"\r\n\x1b[?2004hu@h:~$ ls -l\r\n\x1b[?2004l\r", []string{"ls -l"}},
		"in two parts": {[]string{">$ ", "<ls", ">ls", ">x\r\n", "< -l", "> -l"}, "\r\n$ ", []string{"ls -l"}},
		"bash displays it after its prompt": {[]string{"<ls -l", ">Welcome\r\n", ">\x1b[?2004hu@h:~$ ls -l"},
			"\r\n\x1b[?2004l\r", []string{"ls -l"}},
		"never displayed, then run by bash": {[]string{"<ls -l", ">Welcome\r\n"},
			"\x1b[?2004hu@h:~$ ls -l\r\n\x1b[?2004l\r", []string{"u@h:~$ ls -l"}},
		// Keys that a program read are not part of the next line.
		"after a pager": {[]string{">--More--", "<q", ">\r\n", ">R1#", "<ls -l", ">ls -l"}, "\r\nR1#", []string{"ls -l"}},
		"after a program that bash ran": {[]string{">\x1b[?2004h$ ", "<ls x\r", ">ls x\r\n\x1b[?2004l\r", "<q", ">\r\n", ">\x1b[?2004hother$ ",
			"<ls -l", ">ls -l"}, "\r\n\x1b[?2004l\r", []string{"ls x", "ls -l"}},
		"after Ctrl-C": {[]string{">$ ", "<touch /tmp/zz", ">touch /tmp/zz", "<\x03", ">^C\r\n$ ", "<ls -l", ">ls -l"}, "\r\n$ ", []string{"ls -l"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newUnechoedRun(t, allowSome, denyRest)
			if name == "after Ctrl-C" {
				r = newUnechoedRun(t, noTouch)
			}
			if got := r.play(c.script...); got != "\r" {
				t.Fatalf("the target got %q, told %q", got, r.told.String())
			}
			r.out(c.after)
			if got := r.commands(); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("recorded %q, want %q", got, c.want)
			}
		})
	}
}

// A password is not recorded when output lands while it is typed.
func TestPasswordCutByOutputIsNotRecorded(t *testing.T) {
	r := newUnechoedRun(t, allowSome, denyRest)
	if got := r.play(">[sudo] password for u: ", "<hunt", ">job done\r\n", "<er2"); got != "\r" {
		t.Fatalf("the target got %q", got)
	}
	r.out("\r\n$ ")
	r.nowhere("hunt")
	r.nowhere("er2")
	if len(r.recorded) != 0 {
		t.Fatalf("recorded %q", r.commands())
	}
}

// Keys that only look plain do not hide what the line editor displays: a
// recalled line is checked whole.
func TestCommandPoliciesRecalledLineTypedAhead(t *testing.T) {
	r := newUnechoedRun(t, noTouch)
	if got := r.play("<\x10; ls", ">Welcome\r\n", ">\x1b[?2004hu@h:~$ touch /tmp/zz; ls"); got != "\x03" {
		t.Fatalf("the target got %q, recorded %q", got, strings.Join(r.commands(), "|"))
	}
}
