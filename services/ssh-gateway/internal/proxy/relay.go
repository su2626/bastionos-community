// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Live views relayed between replicas (ADR-0038, ADR-0114). A view
// redeemed here of a connection another replica holds is passed on to
// that replica, which serves it as to a browser; this replica keeps the
// view's life (heartbeats, control, end). How views travel between
// replicas is the Enterprise build's (ViewRelay): the core holds only the
// two ends of a view.

const (
	headerInstance = "X-Bastion-Gateway-Instance"
	headerPeer     = "X-Bastion-Gateway-Peer"

	viewMonitor = "monitor"
	viewJoin    = "join"

	// watchRelayLost: the replica that holds the connection could not be
	// reached, or the link to it broke.
	watchRelayLost = "relay_lost"
)

// Reasons a relayed view ends, as a ViewRelay returns them.
const (
	// ViewLeft: the viewer left.
	ViewLeft = watchLeft
	// ViewRelayLost: the replica that holds the connection could not be
	// reached, or the link to it broke.
	ViewRelayLost = watchRelayLost
)

// RelayReadLimit is the read limit of a link that carries a view from the
// replica that holds its connection: a message of the view's backlog.
const RelayReadLimit = webReadLimit + liveBacklog

// RelayRequest names a view to the replica that holds its connection.
type RelayRequest struct {
	// URL is the holder's peer URL, as the control plane gave it.
	URL string
	// OrgID, Kind (monitor or join) and ID name the view; the holder checks
	// it with the control plane (Relays).
	OrgID, Kind, ID string
	// Access and ControlRefused are the invitee's at the start.
	Access         string
	ControlRefused bool
}

// AccessChange is a change of an invitee's control, to pass on to the
// holder.
type AccessChange struct {
	Access         string
	ControlRefused bool
}

// ViewRelay passes live views between replicas: the Enterprise build's.
type ViewRelay interface {
	// Relay passes the view on ws, the viewer's WebSocket, on to the
	// replica that holds its connection until the view ends there, the
	// viewer leaves (ViewLeft), the link breaks (ViewRelayLost) or ctx
	// ends, and returns why. The viewer's keys reach the holder only
	// while control is true; changes are the invitee's, to pass on.
	Relay(ctx context.Context, ws *websocket.Conn, r RelayRequest, control *atomic.Bool, changes <-chan AccessChange, log *slog.Logger) string
}

// RelayedView is a view this replica serves to another one.
type RelayedView struct {
	ConnectionID string    `json:"connection_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	GuestID      string    `json:"guest_id,omitempty"`
}

// Relays is the part of the control plane that checks relayed views.
type Relays interface {
	RelayView(ctx context.Context, org, kind, id string) (RelayedView, error)
}

// RelayView implements Relays.
func (c *HTTPControlPlane) RelayView(ctx context.Context, org, kind, id string) (RelayedView, error) {
	var v RelayedView
	err := c.call(ctx, "/views/relay", map[string]string{"org_id": org, "kind": kind, "id": id}, &v)
	return v, err
}

// ServePeerView serves on ws, the link of another replica, the view r
// that replica relays, once the control plane confirmed it is of a
// connection this replica holds. The other replica keeps the view's life:
// it says when the invitee's control changes, and closes the link to end
// it. ws must come from a replica authenticated by mTLS.
func (s *Server) ServePeerView(ctx context.Context, ws *websocket.Conn, r RelayRequest) {
	relays, ok := s.CP.(Relays)
	if !ok || s.Live == nil {
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	if r.Kind != viewMonitor && r.Kind != viewJoin {
		refuseWeb(ws, "BAD_REQUEST", "")
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	rv, err := relays.RelayView(rctx, r.OrgID, r.Kind, r.ID)
	cancel()
	if err != nil || (r.Kind == viewJoin) != (rv.GuestID != "") {
		s.Log.Info("relayed view refused", "kind", r.Kind, "view_id", r.ID, "code", Code(err))
		refuseWeb(ws, "CONNECTION_ENDED", msgWatchGone)
		return
	}
	v := view{connection: rv.ConnectionID, expires: rv.ExpiresAt, end: func(string) {}, peer: true}
	if rv.GuestID != "" {
		v.guest, v.mode, v.refused = rv.GuestID, r.Access, r.ControlRefused
		if v.mode != shareControl {
			v.mode = shareObserve
		}
	}
	log := s.Log.With("connection_id", rv.ConnectionID, "view_id", r.ID, "relayed", true)
	s.serveView(ctx, ws, v, log)
}

// relayView serves v, of a connection another replica holds, on ws
// through that replica.
func (s *Server) relayView(ctx context.Context, ws *websocket.Conn, v view, log *slog.Logger) {
	wctx, stop := context.WithDeadline(ctx, v.expires)
	defer stop()
	end := func(r string) {
		v.end(r)
		fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sendControl(fctx, ws, webMessage{Type: "exit", Reason: r})
		_ = ws.Close(websocket.StatusNormalClosure, r)
		log.Info("relayed live view ended", "reason", r)
	}
	if s.Relay == nil {
		end(watchRelayLost)
		return
	}
	reason := make(chan string, 4)
	var control atomic.Bool
	control.Store(v.guest != "" && v.mode == shareControl)
	modes := make(chan view, 1)
	if v.heartbeat != nil {
		go s.checkView(wctx, v, &control, reason, modes, log)
	}
	changes := make(chan AccessChange, 1)
	rctx, cancel := context.WithCancel(wctx)
	defer cancel()
	done := make(chan string, 1)
	req := RelayRequest{URL: v.relay, OrgID: v.org, Kind: v.kind, ID: v.id, Access: v.mode, ControlRefused: v.refused}
	go func() { done <- s.Relay.Relay(rctx, ws, req, &control, changes, log) }()
	for {
		select {
		case m := <-modes:
			select {
			case <-changes:
			default:
			}
			changes <- AccessChange{Access: m.mode, ControlRefused: m.refused}
		case r := <-reason:
			// The view ends here: the viewer is told, then the link goes.
			control.Store(false)
			end(r)
			cancel()
			<-done
			return
		case r := <-done:
			control.Store(false)
			switch {
			case wctx.Err() != nil:
				r = watchEndReason(ctx)
			case r == "" || !validWatchReason(r):
				r = watchEnded
			}
			end(r)
			return
		}
	}
}
