// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// monitorsCP is a fake control plane that also allows live views.
type monitorsCP struct {
	*fakeCP
	mu       sync.Mutex
	used     bool
	allow    bool
	ends     []string
	elsewhee bool
	// connEnded: the control plane says the connection ended.
	connEnded bool
	// failing: heartbeats fail.
	failing bool
	// Session sharing: whether the join ticket was used, the invitee's
	// mode, whether control is refused, why the join must stop.
	joined    bool
	mode      string
	refused   bool
	shareStop string
	joinEnds  []string
	// relay: views are redeemed by this replica for one at that peer URL
	// (ADR-0038); relayed: views this replica serves to others.
	relay   string
	relayed []string
}

func (m *monitorsCP) RelayView(_ context.Context, org, kind, id string) (RelayedView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relayed = append(m.relayed, kind+":"+id)
	switch {
	case org != "o1":
		return RelayedView{}, &APIError{Status: 404, Code: "STATE"}
	case kind == viewMonitor && id == "m1":
		return RelayedView{ConnectionID: "c1", ExpiresAt: time.Now().Add(time.Hour)}, nil
	case kind == viewJoin && id == "j1":
		return RelayedView{ConnectionID: "c1", ExpiresAt: time.Now().Add(time.Hour), GuestID: guestID}, nil
	}
	return RelayedView{}, &APIError{Status: 404, Code: "STATE"}
}

func (m *monitorsCP) Join(_ context.Context, ticket string) (ShareJoin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ticket != "join-ok" || m.joined {
		return ShareJoin{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	m.joined = true
	return ShareJoin{ID: "j1", OrgID: "o1", ConnectionID: "c1", UserID: guestID, Username: "carol", Mode: m.mode,
		ExpiresAt: time.Now().Add(time.Hour), RelayURL: m.relay}, nil
}

func (m *monitorsCP) JoinHeartbeat(context.Context, ShareJoin) (string, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.shareStop, m.mode, m.refused, nil
}

func (m *monitorsCP) JoinEnd(_ context.Context, _ ShareJoin, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.joinEnds = append(m.joinEnds, reason)
	return nil
}

func (m *monitorsCP) set(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

const guestID = "0193a9b0-0000-7000-8000-00000000c0de"

func (m *monitorsCP) Monitor(_ context.Context, ticket string) (Monitor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.elsewhee {
		return Monitor{}, &APIError{Status: 409, Code: "CONNECTION_ELSEWHERE"}
	}
	if ticket != "watch-ok" || m.used {
		return Monitor{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	m.used = true
	return Monitor{ID: "m1", OrgID: "o1", ConnectionID: "c1", ExpiresAt: time.Now().Add(time.Hour), RelayURL: m.relay}, nil
}

func (m *monitorsCP) MonitorHeartbeat(context.Context, Monitor) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.failing:
		return "", &APIError{Status: 500, Code: "INTERNAL"}
	case m.connEnded:
		return watchEnded, nil
	case !m.allow:
		return watchRevoked, nil
	}
	return "", nil
}

func (m *monitorsCP) MonitorEnd(_ context.Context, _ Monitor, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ends = append(m.ends, reason)
	return nil
}

func (m *monitorsCP) Ends() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.ends...)
}

func (m *monitorsCP) setAllow(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allow = v
}

// startLive serves web terminals and live views of grant, recorded.
func startLive(t *testing.T, grant Grant, opts ...func(*Server)) (string, *monitorsCP) {
	t.Helper()
	_, rec := withRecorder(t)
	var mcp *monitorsCP
	url, cp := startWeb(t, grant, append([]func(*Server){func(s *Server) {
		mcp = &monitorsCP{fakeCP: s.CP.(*fakeCP), allow: true, mode: shareObserve}
		s.CP = mcp
		rec(s)
		s.Live = NewHub()
		s.Recorder = &LiveRecorder{Inner: s.Recorder, Hub: s.Live}
		s.HeartbeatInterval = 20 * time.Millisecond
	}}, opts...)...)
	_ = cp
	return url, mcp
}

func watch(t *testing.T, url string) (*webClient, *strings.Builder, webMessage) {
	t.Helper()
	w, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.send(webMessage{Type: "watch", Ticket: "watch-ok"})
	var seen strings.Builder
	return w, &seen, w.next(&seen)
}

func waitEnds(t *testing.T, cp *monitorsCP) []string {
	t.Helper()
	for range 500 {
		if e := cp.Ends(); len(e) > 0 {
			return e
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("live view not ended")
	return nil
}

// An administrator watches a web terminal: what it showed before, then
// what follows; nothing they type reaches the target.
func TestLiveView(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startLive(t, gr)
	user, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	user.send(webMessage{Type: "start", Ticket: "ticket-ok", Cols: 100, Rows: 30})
	var shown strings.Builder
	if m := user.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	user.typeText("echo one\r\n")
	user.waitShown(&shown, "echo one\r\n")

	w, seen, ready := watch(t, url)
	if ready.Type != "ready" || ready.Mode != "watch" || ready.Channel != 1 || ready.Cols != 100 || ready.Rows != 30 {
		t.Fatalf("watch ready: %+v", ready)
	}
	w.waitShown(seen, "echo one\r\n") // the backlog
	w.typeText("touch /tmp/watcher\r\n")
	user.typeText("echo two\r\n")
	w.waitShown(seen, "echo two\r\n")
	user.send(webMessage{Type: "resize", Cols: 120, Rows: 40})
	if m := w.next(seen); m.Type != "resize" || m.Cols != 120 || m.Rows != 40 {
		t.Fatalf("resize: %+v", m)
	}
	if strings.Contains(shown.String(), "watcher") {
		t.Fatalf("the watcher's keys reached the terminal: %q", shown.String())
	}
	for _, c := range cp.Commanded() {
		if strings.Contains(c.Command, "watcher") {
			t.Fatalf("the watcher's keys ran: %+v", c)
		}
	}

	// The control plane learns of the end before the channel closes
	// here: the view still ends as the connection's, with its last output.
	cp.mu.Lock()
	cp.connEnded = true
	cp.mu.Unlock()
	time.Sleep(60 * time.Millisecond) // a few heartbeats
	user.typeText("echo last\r\n")
	w.waitShown(seen, "echo last\r\n")

	// The user leaves: the view ends with the connection.
	_ = user.ws.Close(websocket.StatusNormalClosure, "")
	if m := w.next(seen); m.Type != "exit" || m.Reason != watchEnded {
		t.Fatalf("exit: %+v", m)
	}
	if e := waitEnds(t, cp); e[0] != watchEnded {
		t.Fatalf("ends %q", e)
	}
}

// A view stops when the control plane withdraws it; a ticket for a
// connection held elsewhere, or used, is refused.
func TestLiveViewRefusals(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startLive(t, gr)
	user, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	user.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := user.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	w, seen, ready := watch(t, url)
	if ready.Type != "ready" {
		t.Fatalf("watch ready: %+v", ready)
	}
	cp.setAllow(false)
	if m := w.next(seen); m.Type != "exit" || m.Reason != watchRevoked {
		t.Fatalf("revoked: %+v", m)
	}
	if e := waitEnds(t, cp); e[0] != watchRevoked {
		t.Fatalf("ends %q", e)
	}
	// The terminal goes on.
	user.typeText("echo still\r\n")
	user.waitShown(&shown, "echo still\r\n")

	// Used ticket.
	_, _, m := watch(t, url)
	if m.Type != "error" || m.Code != "UNAUTHENTICATED" {
		t.Fatalf("used ticket: %+v", m)
	}
	cp.mu.Lock()
	cp.elsewhee = true
	cp.mu.Unlock()
	if _, _, m := watch(t, url); m.Type != "error" || m.Code != "CONNECTION_ELSEWHERE" {
		t.Fatalf("elsewhere: %+v", m)
	}
}

// Channels the hub keeps: the backlog is bounded, a channel that ends
// leaves the hub.
func TestHub(t *testing.T) {
	h := NewHub()
	lc := h.add("c", 2)
	if got, _ := h.first("c"); got != nil {
		t.Fatal("a channel that did not start is shown")
	}
	lc.start()
	lc.output([]byte(strings.Repeat("x", liveBacklog)))
	lc.output([]byte("tail"))
	w, _, _, backlog, ok := lc.watch()
	if !ok || len(backlog) != liveBacklog || !strings.HasSuffix(string(backlog), "tail") {
		t.Fatalf("backlog %d", len(backlog))
	}
	// A watcher that reads nothing is dropped, not waited for.
	for range liveQueue + 1 {
		lc.output([]byte("y"))
	}
	if _, open := <-w.out; !open {
		t.Fatal("first queued chunk missing")
	}
	n := 0
	for range w.out {
		n++
	}
	if !w.dropped || n != liveQueue-1 {
		t.Fatalf("dropped %v after %d", w.dropped, n)
	}
	lc.finish()
	if h.Has("c") {
		t.Fatal("ended channel kept")
	}
}

// A view whose watcher cannot be checked for too long ends.
func TestLiveViewUnchecked(t *testing.T) {
	old := watchCheckLimit
	watchCheckLimit = 100 * time.Millisecond
	t.Cleanup(func() { watchCheckLimit = old })
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startLive(t, gr)
	user, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	user.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := user.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	w, seen, ready := watch(t, url)
	if ready.Type != "ready" {
		t.Fatalf("watch ready: %+v", ready)
	}
	cp.mu.Lock()
	cp.failing = true
	cp.mu.Unlock()
	if m := w.next(seen); m.Type != "exit" || m.Reason != watchUnchecked {
		t.Fatalf("unchecked: %+v", m)
	}
	if e := waitEnds(t, cp); e[0] != watchUnchecked {
		t.Fatalf("ends %q", e)
	}
}

// An invitee joins a web terminal: they see it, type only while they
// have control, and what they type is attributed to them; the view
// stops when the invitation is revoked.
func TestShareJoin(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startLive(t, gr)
	user, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	user.send(webMessage{Type: "start", Ticket: "ticket-ok", Cols: 100, Rows: 30})
	var shown strings.Builder
	if m := user.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	user.typeText("echo one\r\n")
	user.waitShown(&shown, "echo one\r\n")

	g, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.send(webMessage{Type: "join", Ticket: "join-ok"})
	var seen strings.Builder
	if m := g.next(&seen); m.Type != "ready" || m.Mode != "join" || m.Access != shareObserve || m.Cols != 100 {
		t.Fatalf("join ready: %+v", m)
	}
	g.waitShown(&seen, "echo one\r\n")
	// An observer's keys go nowhere.
	g.typeText("touch /tmp/observer\r\n")
	time.Sleep(50 * time.Millisecond)

	// Control granted: the invitee types in the session.
	cp.set(func() { cp.mode = shareControl })
	if m := g.next(&seen); m.Type != "access" || m.Access != shareControl {
		t.Fatalf("control: %+v", m)
	}
	g.typeText("echo guest\r\n")
	user.waitShown(&shown, "echo guest\r\n")
	g.waitShown(&seen, "echo guest\r\n")

	// Control the invitee's own access refuses: back to observing.
	cp.set(func() { cp.mode, cp.refused = shareObserve, true })
	if m := g.next(&seen); m.Type != "access" || m.Access != shareObserve || !m.ControlRefused {
		t.Fatalf("refused: %+v", m)
	}
	g.typeText("touch /tmp/refused\r\n")
	user.typeText("echo two\r\n")
	user.waitShown(&shown, "echo two\r\n")
	for _, bad := range []string{"observer", "refused"} {
		if strings.Contains(shown.String(), bad) {
			t.Fatalf("keys of an invitee without control reached the terminal: %q", shown.String())
		}
	}
	var attributed bool
	for _, c := range cp.Commanded() {
		if strings.Contains(c.Command, "echo guest") {
			attributed = len(c.TypedBy) == 1 && c.TypedBy[0] == guestID
		}
		if strings.Contains(c.Command, "echo one") && len(c.TypedBy) > 0 {
			t.Fatalf("the user's line attributed to an invitee: %+v", c)
		}
	}
	if !attributed {
		t.Fatalf("the invitee's line is not attributed: %+v", cp.Commanded())
	}

	// Revoked: the view stops, the terminal goes on.
	cp.set(func() { cp.shareStop = "share_revoked" })
	if m := g.next(&seen); m.Type != "exit" || m.Reason != "share_revoked" {
		t.Fatalf("revoked: %+v", m)
	}
	user.typeText("echo still\r\n")
	user.waitShown(&shown, "echo still\r\n")
	cp.mu.Lock()
	ends := append([]string(nil), cp.joinEnds...)
	cp.mu.Unlock()
	if len(ends) != 1 || ends[0] != "share_revoked" {
		t.Fatalf("join ends: %q", ends)
	}

	// The ticket was used.
	again, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	again.send(webMessage{Type: "join", Ticket: "join-ok"})
	var none strings.Builder
	if m := again.next(&none); m.Type != "error" || m.Code != "UNAUTHENTICATED" {
		t.Fatalf("used ticket: %+v", m)
	}
}
