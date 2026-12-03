// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// fakeRelay stands for the Enterprise build's ViewRelay: it records what
// it was asked, the invitee's changes and the keys that reached it while
// control was given; it ends the view at once with reason when ends, and
// otherwise when the viewer leaves or ctx ends.
type fakeRelay struct {
	ends   bool
	reason string

	mu      sync.Mutex
	reqs    []RelayRequest
	changes []AccessChange
	keys    strings.Builder
	stopped chan struct{}
}

func (f *fakeRelay) Relay(ctx context.Context, ws *websocket.Conn, r RelayRequest, control *atomic.Bool, changes <-chan AccessChange, _ *slog.Logger) string {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()
	if f.ends {
		return f.reason
	}
	defer close(f.stopped)
	left := make(chan struct{})
	go func() {
		defer close(left)
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary && control.Load() {
				f.mu.Lock()
				f.keys.Write(data)
				f.mu.Unlock()
			}
		}
	}()
	for {
		select {
		case c := <-changes:
			f.mu.Lock()
			f.changes = append(f.changes, c)
			f.mu.Unlock()
		case <-left:
			return ViewLeft
		case <-ctx.Done():
			return ViewRelayLost
		}
	}
}

func (f *fakeRelay) state() ([]RelayRequest, []AccessChange, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RelayRequest(nil), f.reqs...), append([]AccessChange(nil), f.changes...), f.keys.String()
}

// startRelaying serves views redeemed for a connection the replica at
// peer holds, passed on by relay.
func startRelaying(t *testing.T, relay ViewRelay) (string, *monitorsCP) {
	t.Helper()
	gr := grantFor(t, targetServer(t, signer(t)))
	url, cp := startLive(t, gr, func(s *Server) { s.Relay = relay })
	cp.relay = "https://peer.test"
	return url, cp
}

// An invitee's view of a connection another replica holds is passed on
// to the relay, which gets the view's name, the invitee's changes and
// their keys only while they have control; the control plane's
// revocation ends it here, and the relay is stopped.
func TestRelayedViewLife(t *testing.T) {
	relay := &fakeRelay{stopped: make(chan struct{})}
	url, cp := startRelaying(t, relay)
	g, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.send(webMessage{Type: "join", Ticket: "join-ok"})
	waitFor(t, func() bool { r, _, _ := relay.state(); return len(r) == 1 })
	if r, _, _ := relay.state(); r[0] != (RelayRequest{URL: "https://peer.test", OrgID: "o1", Kind: viewJoin, ID: "j1", Access: shareObserve}) {
		t.Fatalf("request: %+v", r[0])
	}
	g.typeText("touch /tmp/observer\r\n")
	time.Sleep(50 * time.Millisecond)
	cp.set(func() { cp.mode = shareControl })
	waitFor(t, func() bool { _, c, _ := relay.state(); return len(c) == 1 })
	if _, c, _ := relay.state(); c[0] != (AccessChange{Access: shareControl}) {
		t.Fatalf("change: %+v", c[0])
	}
	g.typeText("echo guest\r\n")
	waitFor(t, func() bool { _, _, k := relay.state(); return strings.Contains(k, "echo guest") })
	if _, _, k := relay.state(); strings.Contains(k, "observer") {
		t.Fatalf("keys without control passed on: %q", k)
	}

	cp.set(func() { cp.shareStop = "share_revoked" })
	var seen strings.Builder
	if m := g.next(&seen); m.Type != "exit" || m.Reason != "share_revoked" {
		t.Fatalf("revoked: %+v", m)
	}
	go func() { // the invitee's end of the closing handshake
		for {
			if _, _, err := g.ws.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	select {
	case <-relay.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay goes on")
	}
	cp.mu.Lock()
	ends := append([]string(nil), cp.joinEnds...)
	cp.mu.Unlock()
	if len(ends) != 1 || ends[0] != "share_revoked" {
		t.Fatalf("join ends: %q", ends)
	}
}

// The relay's reason ends the view, a reason that is not one is
// connection_ended, and without a relay the view ends at once.
func TestRelayEnds(t *testing.T) {
	for _, c := range []struct {
		relay ViewRelay
		want  string
	}{
		{&fakeRelay{ends: true, reason: ViewRelayLost}, watchRelayLost},
		{&fakeRelay{ends: true, reason: "monitor_revoked"}, watchRevoked},
		{&fakeRelay{ends: true, reason: "Not a reason!"}, watchEnded},
		{&fakeRelay{ends: true, reason: ""}, watchEnded},
		{nil, watchRelayLost},
	} {
		url, cp := startRelaying(t, c.relay)
		w, _, m := watch(t, url)
		_ = w
		if m.Type != "exit" || m.Reason != c.want {
			t.Fatalf("%v: %+v", c.relay, m)
		}
		if e := waitEnds(t, cp); e[0] != c.want {
			t.Fatalf("ends %q", e)
		}
	}
}

// The holder serves a view another replica relays once the control plane
// confirmed it, and refuses any other.
func TestServePeerView(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	var a *Server
	urlA, cpA := startLive(t, gr, func(s *Server) { a = s })
	user, err := dialWeb(t, urlA, nil)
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

	reqs := make(chan RelayRequest, 1)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		ws.SetReadLimit(RelayReadLimit)
		a.ServePeerView(r.Context(), ws, <-reqs)
	}))
	t.Cleanup(peer.Close)
	open := func(r RelayRequest) (*webClient, *strings.Builder, webMessage) {
		t.Helper()
		reqs <- r
		c, err := dialWeb(t, "ws"+strings.TrimPrefix(peer.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		var seen strings.Builder
		return c, &seen, c.next(&seen)
	}

	v, seen, m := open(RelayRequest{OrgID: "o1", Kind: viewMonitor, ID: "m1"})
	if m.Type != "ready" || m.Mode != "watch" || m.Cols != 100 {
		t.Fatalf("relayed ready: %+v", m)
	}
	v.waitShown(seen, "echo one\r\n")
	user.typeText("echo two\r\n")
	v.waitShown(seen, "echo two\r\n")
	cpA.mu.Lock()
	relayed := append([]string(nil), cpA.relayed...)
	cpA.mu.Unlock()
	if len(relayed) != 1 || relayed[0] != "monitor:m1" {
		t.Fatalf("holder's checks: %q", relayed)
	}
	if e := cpA.Ends(); len(e) != 0 {
		t.Fatalf("the holder records the end of a relayed view: %q", e)
	}

	for _, c := range []struct {
		r    RelayRequest
		code string
	}{
		{RelayRequest{OrgID: "o2", Kind: viewMonitor, ID: "m1"}, "CONNECTION_ENDED"},
		{RelayRequest{OrgID: "o1", Kind: viewJoin, ID: "m1"}, "CONNECTION_ENDED"},
		{RelayRequest{OrgID: "o1", Kind: "terminal", ID: "m1"}, "BAD_REQUEST"},
	} {
		if _, _, m := open(c.r); m.Type != "error" || m.Code != c.code {
			t.Fatalf("%+v: %+v", c.r, m)
		}
	}
}

// A withdrawal of control relayed to the holder takes effect while the
// invitee's earlier keys wait for the typing lock: once the lock is free,
// they are refused.
func TestRelayedWithdrawalWhileTyping(t *testing.T) {
	s := &Server{Live: NewHub(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	lc := s.Live.add("c1", 1)
	lc.start()
	entered, release := make(chan struct{}), make(chan struct{})
	allowed := make(chan bool, 1)
	lc.setInput(func(_ string, _ []byte, may func() bool) error {
		close(entered)
		<-release // the typing lock is held elsewhere
		allowed <- may()
		return nil
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		s.serveView(r.Context(), ws, view{connection: "c1", expires: time.Now().Add(time.Minute), end: func(string) {},
			peer: true, guest: "g", mode: shareControl}, s.Log)
	}))
	t.Cleanup(srv.Close)
	ctx := t.Context()
	ws, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.CloseNow() }()
	if _, data, err := ws.Read(ctx); err != nil || !strings.Contains(string(data), `"ready"`) {
		t.Fatalf("ready: %q %v", data, err)
	}
	go func() { // the view's output is not looked at
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				return
			}
		}
	}()
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("rm -rf /tmp/x\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the keys were not passed on")
	}
	if err := sendControl(ctx, ws, webMessage{Type: "access", Access: shareObserve}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the withdrawal is read while the keys wait
	close(release)
	select {
	case ok := <-allowed:
		if ok {
			t.Fatal("keys queued before a withdrawal ran after it")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the keys never ran")
	}
}
