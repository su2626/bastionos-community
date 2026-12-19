// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// TestBroadcastMarksLines: lines reported while the terminal is in a
// broadcast name it (ADR-0148); before and after, none.
func TestBroadcastMarksLines(t *testing.T) {
	l, term, items := typedByLog(t)
	const group = "0193d1a8-5c3e-7b6a-9f00-2b3c4d5e6f70"
	if err := l.Typed(term, []byte("echo before\r")); err != nil {
		t.Fatal(err)
	}
	if !l.Broadcast(group) {
		t.Fatal("group refused")
	}
	if err := l.Typed(term, []byte("echo during\r")); err != nil {
		t.Fatal(err)
	}
	if !l.Broadcast("") {
		t.Fatal("leaving refused")
	}
	if err := l.Typed(term, []byte("echo after\r")); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items() {
		got = append(got, it.Command+":"+it.Broadcast)
	}
	if want := "echo before:,echo during:" + group + ",echo after:"; strings.Join(got, ",") != want {
		t.Fatalf("commands\n got %s\nwant %s", strings.Join(got, ","), want)
	}
}

// TestBroadcastRefusesBadGroups: a group that is not a UUID is refused
// and leaves the terminal as it was.
func TestBroadcastRefusesBadGroups(t *testing.T) {
	l, _, _ := typedByLog(t)
	for _, g := range []string{"x", "00000000-0000-0000-0000-000000000000", strings.Repeat("a", 300)} {
		if l.Broadcast(g) {
			t.Errorf("group %q accepted", g)
		}
	}
	if l.broadcast.Load() != nil {
		t.Fatal("a refused group was kept")
	}
}

// TestBroadcastKeepsPolicies: a line broadcast to a terminal is checked
// by that terminal's own policies like any other, and its refusal names
// the broadcast.
func TestBroadcastKeepsPolicies(t *testing.T) {
	set, err := cmdpolicy.Compile([]cmdpolicy.Rule{{ID: "p", Name: "no rm", Version: 1, Priority: 10, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchContains, Patterns: []string{"rm "}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []CommandItem
	l := newCommandLog(1, func(it CommandItem) error { got = append(got, it); return nil }, set)
	l.Terminal(80)
	term := &echoTerminal{log: l}
	if err := l.Output([]byte("$ ")); err != nil {
		t.Fatal(err)
	}
	const group = "0193d1a8-5c3e-7b6a-9f00-2b3c4d5e6f70"
	l.Broadcast(group)
	if err := l.Typed(term, []byte("rm -rf /tmp/x\r")); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Policy == nil || got[0].Policy.Action != cmdpolicy.ActionDeny || got[0].Broadcast != group {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(term.received(), "\r") {
		t.Fatalf("the refused line reached the target: %q", term.received())
	}
}
