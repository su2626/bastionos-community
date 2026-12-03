// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// reviewingCP is a control plane that holds commands for a review: the
// first wait of a review answers decide's state for its command.
type reviewingCP struct {
	*fakeCP
	decide func(command string) ReviewState
	fail   bool // every request fails

	mu      sync.Mutex
	asked   []CommandItem
	waits   int
	pending map[string]string // review → command
}

func (r *reviewingCP) RequestReview(_ context.Context, _ Grant, it CommandItem) (ReviewState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return ReviewState{}, &APIError{Status: 409, Code: "UNAVAILABLE"}
	}
	r.asked = append(r.asked, it)
	id := "r-" + string(rune('0'+len(r.asked)))
	if r.pending == nil {
		r.pending = map[string]string{}
	}
	r.pending[id] = it.Command
	return ReviewState{ID: id, Status: reviewPending, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (r *reviewingCP) WaitReview(_ context.Context, _ Grant, id string, _ time.Duration) (ReviewState, error) {
	r.mu.Lock()
	r.waits++
	command := r.pending[id]
	r.mu.Unlock()
	st := r.decide(command)
	st.ID = id
	return st, nil
}

func (r *reviewingCP) requests() []CommandItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]CommandItem(nil), r.asked...)
}

func reviewGrant(t *testing.T) Grant {
	g := policyGrant(t)
	g.CommandPolicies = append(g.CommandPolicies, cmdpolicy.Rule{ID: "p-restart", Name: "Restarts", Version: 1, Priority: 10,
		Action: cmdpolicy.ActionReview, Match: cmdpolicy.MatchContains, Patterns: []string{"restart"}, IgnoreCase: true})
	return g
}

func carolDecides(command string) ReviewState {
	if strings.Contains(command, "db") {
		return ReviewState{Status: reviewDenied, Reviewer: "carol", Comment: "not during the freeze"}
	}
	return ReviewState{Status: reviewApproved, Reviewer: "carol"}
}

func withReviewer(rv **reviewingCP, decide func(string) ReviewState, fail bool) func(*Server) {
	return func(s *Server) {
		*rv = &reviewingCP{fakeCP: s.CP.(*fakeCP), decide: decide, fail: fail}
		s.CP = *rv
	}
}

// reviewsSeen formats reported commands as "command:review".
func reviewsSeen(items []CommandItem) string {
	var out []string
	for _, it := range items {
		if it.Policy != nil && it.Policy.Action == cmdpolicy.ActionReview {
			out = append(out, it.Command+":"+it.ReviewID)
		}
	}
	return strings.Join(out, ",")
}

// TestCommandReviewOnExec: a held command runs once approved, is refused
// when denied, and is refused when no review can be had (ADR-0076).
func TestCommandReviewOnExec(t *testing.T) {
	var rv *reviewingCP
	g := startGateway(t, reviewGrant(t), withReviewer(&rv, carolDecides, false))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	s := mustSession(t, c)
	var stdout, stderr syncBuffer
	s.Stdout, s.Stderr = &stdout, &stderr
	var exit *ssh.ExitError
	if err := s.Run("systemctl restart nginx"); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("approved command: %v", err)
	}
	if stdout.String() != "ran: systemctl restart nginx" || !strings.Contains(stderr.String(), `policy "Restarts" holds this command`) ||
		!strings.Contains(stderr.String(), "approved by carol") {
		t.Fatalf("approved command: stdout %q stderr %q", stdout.String(), stderr.String())
	}

	s = mustSession(t, c)
	stdout, stderr = syncBuffer{}, syncBuffer{}
	s.Stdout, s.Stderr = &stdout, &stderr
	if err := s.Run("restart db"); !errors.As(err, &exit) || exit.ExitStatus() != 126 {
		t.Fatalf("denied command: %v", err)
	}
	if strings.Contains(stdout.String(), "ran:") || !strings.Contains(stderr.String(), "denied by carol: not during the freeze") {
		t.Fatalf("denied command: stdout %q stderr %q", stdout.String(), stderr.String())
	}
	asked := rv.requests()
	if len(asked) != 2 || asked[0].Command != "systemctl restart nginx" || asked[0].Policy.ID != "p-restart" || asked[0].Source != SourceExec {
		t.Fatalf("asked: %+v", asked)
	}
	// Both are recorded with their review; only the approved one has an
	// exit status.
	if got := reviewsSeen(g.cp.Commanded()); got != "systemctl restart nginx:r-1,systemctl restart nginx:r-1,restart db:r-2" {
		t.Fatalf("records: %s", got)
	}
	if got := commandsSeen(g.cp.Commanded()); !strings.Contains(got, "exec:systemctl restart nginx:exit=3:review=Restarts") ||
		strings.Contains(got, "restart db:exit") {
		t.Fatalf("records: %s", got)
	}
}

// TestCommandReviewUnavailable: without a review, a held command never
// runs (fail closed).
func TestCommandReviewUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  func(*Server)
	}{
		{"control plane refuses", withReviewer(new(*reviewingCP), carolDecides, true)},
		{"control plane cannot hold", func(*Server) {}},
		{"never decided", withReviewer(new(*reviewingCP), func(string) ReviewState {
			return ReviewState{Status: reviewExpired}
		}, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := startGateway(t, reviewGrant(t), tc.opt)
			c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			s := mustSession(t, c)
			var stdout, stderr syncBuffer
			s.Stdout, s.Stderr = &stdout, &stderr
			var exit *ssh.ExitError
			if err := s.Run("systemctl restart nginx"); !errors.As(err, &exit) || exit.ExitStatus() != 126 || strings.Contains(stdout.String(), "ran:") {
				t.Fatalf("held command ran: %v %q", err, stdout.String())
			}
			if !strings.Contains(stderr.String(), `command refused by the BastionOS policy "Restarts"`) {
				t.Fatalf("stderr %q", stderr.String())
			}
			if got := commandsSeen(g.cp.Commanded()); got != "exec:systemctl restart nginx:review=Restarts" {
				t.Fatalf("records: %s", got)
			}
		})
	}
}

// TestCommandReviewOnTerminal: Enter of a held line reaches the target
// only once approved; a denied line is cleared.
func TestCommandReviewOnTerminal(t *testing.T) {
	var rv *reviewingCP
	g := startGateway(t, reviewGrant(t), withReviewer(&rv, carolDecides, false))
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
	_, _ = in.Write([]byte("restart web\n"))
	waitFor(t, func() bool { return len(g.cp.Commanded()) == 1 })
	_, _ = in.Write([]byte("restart db\nnever\n"))
	waitFor(t, func() bool { return len(g.cp.Commanded()) == 2 })
	waitFor(t, func() bool { return strings.Contains(echoed.String(), "\x15") })
	if got := reviewsSeen(g.cp.Commanded()); got != "restart web:r-1,restart db:r-2" {
		t.Fatalf("records: %s", got)
	}
	out := echoed.String()
	if !strings.Contains(out, "approved by carol") || !strings.Contains(out, "denied by carol: not during the freeze") ||
		strings.Contains(out, "restart db\n") || strings.Contains(out, "never") {
		t.Fatalf("terminal: %q", out)
	}
	if asked := rv.requests(); len(asked) != 2 || asked[1].Source != SourceTerminal {
		t.Fatalf("asked: %+v", asked)
	}
	_ = in.Close()
	_ = sh.Wait()
}
