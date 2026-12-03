// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// echoTerminal is a target that echoes what it gets, a newline and a
// prompt after each Enter, through the command log's display.
type echoTerminal struct {
	log  *commandLog
	mu   sync.Mutex
	got  bytes.Buffer
	sent int
}

func (e *echoTerminal) Write(p []byte) (int, error) {
	e.mu.Lock()
	e.got.Write(p)
	e.sent++
	e.mu.Unlock()
	if err := e.log.Output([]byte(strings.ReplaceAll(string(p), "\r", "\r\n$ "))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (e *echoTerminal) received() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.got.String()
}

func typedByLog(t *testing.T) (*commandLog, *echoTerminal, func() []CommandItem) {
	t.Helper()
	var mu sync.Mutex
	var items []CommandItem
	l := newCommandLog(1, func(it CommandItem) error {
		mu.Lock()
		defer mu.Unlock()
		items = append(items, it)
		return nil
	}, nil)
	l.Terminal(80)
	term := &echoTerminal{log: l}
	if err := term.log.Output([]byte("$ ")); err != nil {
		t.Fatal(err)
	}
	return l, term, func() []CommandItem {
		mu.Lock()
		defer mu.Unlock()
		return append([]CommandItem(nil), items...)
	}
}

// TestTypedByEachLine: lines an invitee typed ahead in one write, without
// policies, each name them; the user's own lines name nobody.
func TestTypedByEachLine(t *testing.T) {
	l, term, items := typedByLog(t)
	always := func() bool { return true }
	if err := l.TypedBy(term, []byte("echo one\recho two\r"), guestID, always); err != nil {
		t.Fatal(err)
	}
	if err := l.Typed(term, []byte("echo three\r")); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items() {
		got = append(got, it.Command+":"+strings.Join(it.TypedBy, "+"))
	}
	if want := "echo one:" + guestID + ",echo two:" + guestID + ",echo three:"; strings.Join(got, ",") != want {
		t.Fatalf("commands\n got %s\nwant %s", strings.Join(got, ","), want)
	}
}

// TestTypedByWithdrawn: keys of an invitee whose control was withdrawn,
// while they waited or between two lines, never reach the target.
func TestTypedByWithdrawn(t *testing.T) {
	l, term, _ := typedByLog(t)
	never := func() bool { return false }
	if err := l.TypedBy(term, []byte("touch /tmp/x\r"), guestID, never); !errors.Is(err, errControlWithdrawn) {
		t.Fatalf("withdrawn: %v", err)
	}
	if term.received() != "" {
		t.Fatalf("sent while withdrawn: %q", term.received())
	}
	// Withdrawn after the first line was sent.
	calls := 0
	once := func() bool { calls++; return term.received() == "" || !strings.Contains(term.received(), "\r") }
	if err := l.TypedBy(term, []byte("echo one\rtouch /tmp/x\r"), guestID, once); !errors.Is(err, errControlWithdrawn) {
		t.Fatalf("withdrawn between lines: %v", err)
	}
	if got := term.received(); got != "echo one\r" || calls < 3 {
		t.Fatalf("sent: %q (%d checks)", got, calls)
	}

	// Waiting for another person's keys, then withdrawn: nothing is sent.
	l.typing.Lock()
	var allowed sync.Mutex
	allow := true
	may := func() bool { allowed.Lock(); defer allowed.Unlock(); return allow }
	done := make(chan error, 1)
	go func() { done <- l.TypedBy(term, []byte("touch /tmp/y\r"), guestID, may) }()
	allowed.Lock()
	allow = false
	allowed.Unlock()
	l.typing.Unlock()
	if err := <-done; !errors.Is(err, errControlWithdrawn) {
		t.Fatalf("queued keys: %v", err)
	}
	if strings.Contains(term.received(), "/tmp/y") {
		t.Fatalf("queued keys were sent: %q", term.received())
	}
}

// TestTypedByReview: a line an invitee typed in, held for a review,
// names them in the review request, so that they cannot approve it.
func TestTypedByReview(t *testing.T) {
	set, err := cmdpolicy.Compile([]cmdpolicy.Rule{{ID: "p-restart", Name: "Restarts", Version: 1, Priority: 10,
		Action: cmdpolicy.ActionReview, Match: cmdpolicy.MatchContains, Patterns: []string{"restart"}}})
	if err != nil {
		t.Fatal(err)
	}
	l := newCommandLog(1, func(CommandItem) error { return nil }, set)
	l.Terminal(80)
	var asked []CommandItem
	l.hold = func(it CommandItem) (ReviewState, error) {
		asked = append(asked, it)
		return ReviewState{ID: "r-1", Status: reviewApproved, Reviewer: "dave"}, nil
	}
	term := &echoTerminal{log: l}
	if err := term.log.Output([]byte("$ ")); err != nil {
		t.Fatal(err)
	}
	if err := l.TypedBy(term, []byte("systemctl "), guestID, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := l.Typed(term, []byte("restart nginx\r")); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || strings.Join(asked[0].TypedBy, ",") != guestID || asked[0].Command != "systemctl restart nginx" {
		t.Fatalf("asked: %+v", asked)
	}
}
