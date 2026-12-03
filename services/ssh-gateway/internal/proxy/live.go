// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Live monitoring (ADR-0036). What a session channel displays reaches its
// recording through a ChannelRecording; LiveRecorder adds a copy for the
// administrators watching the connection: the last screens of output, then
// what follows, without anything they type ever reaching the target. What
// can be watched is what is recorded: no recording, no live view.

// Live view limits.
const (
	liveBacklog  = 256 << 10 // output kept per channel for a watcher who joins
	liveQueue    = 256       // chunks queued per watcher before it is dropped
	viewKeyQueue = 256       // an invitee's writes waiting to be passed on
)

// Hub holds the channels of the connections this gateway relays, by
// connection ID.
type Hub struct {
	mu    sync.Mutex
	conns map[string]map[int]*liveChannel
	// changed is closed and replaced when a channel is added or ends.
	changed chan struct{}
}

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{conns: map[string]map[int]*liveChannel{}, changed: make(chan struct{})}
}

func (h *Hub) notify() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// liveChannel is one session channel as watchers see it.
type liveChannel struct {
	hub        *Hub
	connection string
	channel    int

	mu         sync.Mutex
	cols, rows int
	started    bool
	ended      bool
	backlog    []byte
	watchers   map[*watcher]struct{}
	// in passes an invitee's keys to the session (ADR-0037); nil until the
	// channel runs a shell, and for anything else.
	in typer
}

// watcher receives a channel's output; out is closed when it is dropped
// or the channel ends.
type watcher struct {
	out     chan liveEvent
	dropped bool
}

type liveEvent struct {
	data       []byte
	cols, rows int // a resize when data is nil
}

func (h *Hub) add(connection string, channel int) *liveChannel {
	h.mu.Lock()
	defer h.mu.Unlock()
	lc := &liveChannel{hub: h, connection: connection, channel: channel, cols: defaultCols, rows: defaultRows,
		watchers: map[*watcher]struct{}{}}
	if h.conns[connection] == nil {
		h.conns[connection] = map[int]*liveChannel{}
	}
	h.conns[connection][channel] = lc
	return lc
}

func (h *Hub) remove(lc *liveChannel) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.conns[lc.connection]; m != nil && m[lc.channel] == lc {
		delete(m, lc.channel)
		if len(m) == 0 {
			delete(h.conns, lc.connection)
		}
	}
	h.notify()
}

// Has reports whether this gateway relays the connection now.
func (h *Hub) Has(connection string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.conns[connection]) > 0
}

// first returns the started channel of the connection with the lowest
// number, and a channel closed when that may change.
func (h *Hub) first(connection string) (*liveChannel, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var best *liveChannel
	for _, lc := range h.conns[connection] {
		lc.mu.Lock()
		ok := lc.started && !lc.ended
		lc.mu.Unlock()
		if ok && (best == nil || lc.channel < best.channel) {
			best = lc
		}
	}
	return best, h.changed
}

func (lc *liveChannel) size(cols, rows int) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.cols, lc.rows = cols, rows
	lc.publish(liveEvent{cols: cols, rows: rows})
}

func (lc *liveChannel) start() {
	lc.mu.Lock()
	first := !lc.started
	lc.started = true
	lc.mu.Unlock()
	if first {
		lc.hub.mu.Lock()
		lc.hub.notify()
		lc.hub.mu.Unlock()
	}
}

func (lc *liveChannel) output(p []byte) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.backlog = append(lc.backlog, p...)
	if over := len(lc.backlog) - liveBacklog; over > 0 {
		lc.backlog = append(lc.backlog[:0:0], lc.backlog[over:]...)
	}
	lc.publish(liveEvent{data: append([]byte(nil), p...)})
}

// publish sends e to each watcher; one that does not keep up is dropped
// (it reconnects for a fresh screen) rather than slowing the session.
// lc.mu is held.
func (lc *liveChannel) publish(e liveEvent) {
	for w := range lc.watchers {
		select {
		case w.out <- e:
		default:
			w.dropped = true
			close(w.out)
			delete(lc.watchers, w)
		}
	}
}

// setInput lets invitees with control type in the channel through in.
func (lc *liveChannel) setInput(in typer) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.in = in
}

// errNoInput is an invitee typing in a channel that takes no keys.
var errNoInput = errors.New("this channel does not take keys")

// typer passes the keys of guest, an invitee, to a channel while may
// reports that they still have control: may is asked again after waiting
// for others' keys and before each line, so keys queued when control is
// withdrawn never reach the channel.
type typer func(guest string, p []byte, may func() bool) error

// errControlWithdrawn is an invitee's keys arriving after their control
// was withdrawn.
var errControlWithdrawn = errors.New("control withdrawn")

// input passes an invitee's keys to the channel while may allows it.
func (lc *liveChannel) input(guest string, p []byte, may func() bool) error {
	lc.mu.Lock()
	in, ended := lc.in, lc.ended
	lc.mu.Unlock()
	if in == nil || ended {
		return errNoInput
	}
	return in(guest, p, may)
}

func (lc *liveChannel) finish() {
	lc.mu.Lock()
	lc.ended = true
	for w := range lc.watchers {
		close(w.out)
		delete(lc.watchers, w)
	}
	lc.mu.Unlock()
	lc.hub.remove(lc)
}

// watch subscribes a watcher; it first gets the size and the backlog.
func (lc *liveChannel) watch() (*watcher, int, int, []byte, bool) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.ended {
		return nil, 0, 0, nil, false
	}
	w := &watcher{out: make(chan liveEvent, liveQueue)}
	lc.watchers[w] = struct{}{}
	return w, lc.cols, lc.rows, append([]byte(nil), lc.backlog...), true
}

func (lc *liveChannel) unwatch(w *watcher) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if _, ok := lc.watchers[w]; ok {
		delete(lc.watchers, w)
		close(w.out)
	}
}

// LiveRecorder records with Inner and shows each channel to the watchers
// of its connection.
type LiveRecorder struct {
	Inner Recorder
	Hub   *Hub
}

// Begin implements Recorder.
func (r *LiveRecorder) Begin(ctx context.Context, g Grant, channel int) (ChannelRecording, error) {
	rec, err := r.Inner.Begin(ctx, g, channel)
	if err != nil || g.Mode == "rdp" || g.Mode == "vnc" {
		// A desktop is not a terminal: no live view of it (ADR-0067).
		return rec, err
	}
	return &liveRecording{inner: rec, live: r.Hub.add(g.ID, channel)}, nil
}

type liveRecording struct {
	inner ChannelRecording
	live  *liveChannel
}

func (r *liveRecording) Size(cols, rows int) {
	r.inner.Size(cols, rows)
	r.live.size(cols, rows)
}

func (r *liveRecording) Start(command string) error {
	if err := r.inner.Start(command); err != nil {
		return err
	}
	r.live.start()
	return nil
}

func (r *liveRecording) Output(p []byte) error {
	// Shown only once recorded: nothing is watched that the recording
	// does not hold.
	if err := r.inner.Output(p); err != nil {
		return err
	}
	r.live.start()
	r.live.output(p)
	return nil
}

func (r *liveRecording) Resize(cols, rows int) error {
	if err := r.inner.Resize(cols, rows); err != nil {
		return err
	}
	r.live.size(cols, rows)
	return nil
}

// SetInput implements inputTaker.
func (r *liveRecording) SetInput(in typer) { r.live.setInput(in) }

// inputTaker is a recording whose channel invitees can type in.
type inputTaker interface {
	SetInput(in typer)
}

// takeInput lets invitees with control type in rec's channel through in,
// when rec is shown live.
func takeInput(rec ChannelRecording, in typer) {
	if t, ok := rec.(inputTaker); ok {
		t.SetInput(in)
	}
}

func (r *liveRecording) Finish() {
	r.live.finish()
	r.inner.Finish()
}

// Monitor is a live view the control plane allowed (ADR-0036).
type Monitor struct {
	ID           string    `json:"id"`
	OrgID        string    `json:"org_id"`
	ConnectionID string    `json:"connection_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	// RelayURL: another replica holds the connection (ADR-0038).
	RelayURL string `json:"relay_url,omitempty"`
}

// Monitors is the part of the control plane that allows live views.
type Monitors interface {
	// Monitor redeems a monitoring ticket.
	Monitor(ctx context.Context, ticket string) (Monitor, error)
	// MonitorHeartbeat answers whether the view may go on: "" when it
	// may, otherwise why not (watchEnded or watchRevoked).
	MonitorHeartbeat(ctx context.Context, m Monitor) (string, error)
	// MonitorEnd reports the end of the view.
	MonitorEnd(ctx context.Context, m Monitor, reason string) error
}

// Reasons a live view ends.
const (
	watchEnded    = "connection_ended"
	watchLeft     = "client_disconnected"
	watchRevoked  = "monitor_revoked"
	watchTooSlow  = "too_slow"
	watchShutdown = "gateway_shutdown"
	// watchUnchecked: the watcher could not be checked for too long.
	watchUnchecked = "monitor_unchecked"
)

// watchEndGrace is how long a view waits for the channels of a connection
// the control plane says ended.
var watchEndGrace = 30 * time.Second

// watchCheckLimit is how long a view goes on while the control plane
// cannot check its watcher.
var watchCheckLimit = 30 * time.Second

// view is a live view being served: a watcher's (ADR-0036) or an
// invitee's (ADR-0037).
type view struct {
	connection string
	expires    time.Time
	// heartbeat answers "" while the view may go on, otherwise why not
	// (watchEnded, watchRevoked, …); mode is the invitee's mode then.
	heartbeat func(ctx context.Context) (stop, mode string, refused bool, err error)
	end       func(reason string)
	// guest is the invitee's user ID, empty for a watcher, who never types.
	guest   string
	mode    string // shareControl: the invitee's keys reach the session
	refused bool   // control was granted, but the invitee's access refuses it
	// relay is the peer URL of the replica that holds the connection, and
	// kind, id and org name the view to it (ADR-0038).
	relay, kind, id, org string
	// peer: the view is served to another replica, which keeps its life
	// and says when the invitee's control changes.
	peer bool
}

// Modes of an invitee.
const (
	shareObserve = "observe"
	shareControl = "control"
)

// webWatch runs a live view of a connection on ws. The watcher's messages
// are read only to notice that it left: nothing reaches the target.
func (s *Server) webWatch(ctx context.Context, ws *websocket.Conn, ticket string) {
	mons, ok := s.CP.(Monitors)
	if !ok || s.Live == nil {
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	m, err := mons.Monitor(rctx, ticket)
	cancel()
	if err != nil {
		s.refuseView(ws, err, "live view refused")
		return
	}
	log := s.Log.With("connection_id", m.ConnectionID, "monitor_id", m.ID)
	s.serveView(ctx, ws, view{
		connection: m.ConnectionID,
		expires:    m.ExpiresAt,
		heartbeat: func(ctx context.Context) (string, string, bool, error) {
			stop, err := mons.MonitorHeartbeat(ctx, m)
			return stop, "", false, err
		},
		end:   func(reason string) { s.endWatch(mons, m, reason) },
		relay: m.RelayURL, kind: viewMonitor, id: m.ID, org: m.OrgID,
	}, log)
}

// webJoin runs an invitee's view of a shared connection on ws (ADR-0037).
// What the invitee types reaches the session only while they have
// control; everything else they send is dropped.
func (s *Server) webJoin(ctx context.Context, ws *websocket.Conn, ticket string) {
	shares, ok := s.CP.(Shares)
	if !ok || s.Live == nil {
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	j, err := shares.Join(rctx, ticket)
	cancel()
	if err != nil {
		s.refuseView(ws, err, "share join refused")
		return
	}
	log := s.Log.With("connection_id", j.ConnectionID, "join_id", j.ID, "invitee", j.UserID)
	s.serveView(ctx, ws, view{
		connection: j.ConnectionID,
		expires:    j.ExpiresAt,
		heartbeat:  func(ctx context.Context) (string, string, bool, error) { return shares.JoinHeartbeat(ctx, j) },
		end: func(reason string) {
			ectx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := shares.JoinEnd(ectx, j, reason); err != nil {
				s.Log.Warn("could not record the end of a share join", "join_id", j.ID, "error", err.Error())
			}
		},
		guest:   j.UserID,
		mode:    j.Mode,
		refused: j.ControlRefused,
		relay:   j.RelayURL, kind: viewJoin, id: j.ID, org: j.OrgID,
	}, log)
}

func (s *Server) refuseView(ws *websocket.Conn, err error, what string) {
	code, msg := webRefusal(err)
	switch Code(err) {
	case "CONNECTION_ELSEWHERE", "CONNECTION_ENDED", "SHARE_ENDED":
		code, msg = Code(err), msgWatchGone
	}
	s.Log.Info(what, "code", Code(err), "error", err.Error())
	refuseWeb(ws, code, msg)
}

// serveView shows the connection of v on ws until the connection ends,
// the viewer leaves, or the control plane stops the view.
func (s *Server) serveView(ctx context.Context, ws *websocket.Conn, v view, log *slog.Logger) {
	if v.relay != "" {
		s.relayView(ctx, ws, v, log)
		return
	}
	if !s.Live.Has(v.connection) {
		v.end(watchEnded)
		refuseWeb(ws, "CONNECTION_ENDED", msgWatchGone)
		return
	}
	wctx, stop := context.WithDeadline(ctx, v.expires)
	defer stop()
	reason := make(chan string, 4)
	var current atomic.Pointer[liveChannel] // the channel shown, which an invitee with control types in
	var control atomic.Bool
	control.Store(v.guest != "" && v.mode == shareControl)
	modes := make(chan view, 1)
	// The invitee's keys are passed on by their own goroutine: passing them
	// on may wait for the typing lock, and a withdrawal of control read
	// meanwhile must take effect at once, before any queued key runs.
	keys := make(chan []byte, viewKeyQueue)
	drain := func() {
		for {
			select {
			case <-keys:
			default:
				return
			}
		}
	}
	go func() {
		for {
			select {
			case data := <-keys:
				lc := current.Load()
				if lc == nil || !control.Load() {
					continue
				}
				if err := lc.input(v.guest, data, control.Load); err != nil {
					log.Info("an invitee's keys were not passed on", "error", err.Error())
				}
			case <-wctx.Done():
				return
			}
		}
	}()
	go func() {
		for {
			typ, data, err := ws.Read(wctx)
			if err != nil {
				reason <- watchLeft
				return
			}
			if typ == websocket.MessageText && v.peer {
				// The relaying replica says the invitee's control changed.
				var m webMessage
				if json.Unmarshal(data, &m) == nil && m.Type == "access" {
					may := v.guest != "" && m.Access == shareControl
					control.Store(may)
					if !may {
						drain()
					}
					select {
					case <-modes:
					default:
					}
					modes <- view{mode: m.Access, refused: m.ControlRefused}
				}
				continue
			}
			if typ != websocket.MessageBinary || !control.Load() {
				continue // a watcher's or an observer's keys go nowhere
			}
			select {
			case keys <- data:
			default:
				log.Info("an invitee's keys were dropped: too many waiting")
			}
		}
	}()
	if v.heartbeat != nil {
		go s.checkView(wctx, v, &control, reason, modes, log)
	}
	send := func(m webMessage) bool { return sendControl(wctx, ws, m) == nil }
	write := func(p []byte) bool {
		c, cancel := context.WithTimeout(wctx, webWriteTimeout)
		defer cancel()
		return ws.Write(c, websocket.MessageBinary, p) == nil
	}
	end := func(r string) {
		control.Store(false)
		v.end(r)
		fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sendControl(fctx, ws, webMessage{Type: "exit", Reason: r})
		_ = ws.Close(websocket.StatusNormalClosure, r)
		log.Info("live view ended", "reason", r)
	}
	readySent := false
	for {
		lc, changed := s.Live.first(v.connection)
		if lc == nil {
			if !s.Live.Has(v.connection) {
				end(watchEnded)
				return
			}
			// Channels opened, none started yet: wait.
			select {
			case <-changed:
				continue
			case r := <-reason:
				end(r)
				return
			case <-wctx.Done():
				end(watchEndReason(ctx))
				return
			}
		}
		w, cols, rows, backlog, ok := lc.watch()
		if !ok {
			continue
		}
		current.Store(lc)
		msg := webMessage{Type: "channel", Connection: v.connection, Cols: dim(cols), Rows: dim(rows), Channel: lc.channel}
		if !readySent {
			msg.Type, msg.Mode = "ready", "watch"
			if v.guest != "" {
				msg.Mode, msg.Access, msg.ControlRefused = "join", v.mode, v.refused
			}
			readySent = true
		}
		if !send(msg) || (len(backlog) > 0 && !write(backlog)) {
			lc.unwatch(w)
			end(watchLeft)
			return
		}
		next := ""
	follow:
		for {
			select {
			case e, open := <-w.out:
				if !open {
					if w.dropped {
						next = watchTooSlow
					}
					break follow
				}
				if e.data == nil {
					if !send(webMessage{Type: "resize", Cols: dim(e.cols), Rows: dim(e.rows)}) {
						next = watchLeft
						break follow
					}
					continue
				}
				if !write(e.data) {
					next = watchLeft
					break follow
				}
			case m := <-modes:
				if !send(webMessage{Type: "access", Access: m.mode, ControlRefused: m.refused}) {
					next = watchLeft
					break follow
				}
			case r := <-reason:
				next = r
				break follow
			case <-wctx.Done():
				next = watchEndReason(ctx)
				break follow
			}
		}
		current.CompareAndSwap(lc, nil)
		lc.unwatch(w)
		if next != "" {
			end(next)
			return
		}
		// The channel ended: follow the next one, if any.
	}
}

// checkView asks the control plane about v at each heartbeat: it stops
// control and sends why on reason when the view must end, and sends the
// invitee's new mode on modes when it changes.
func (s *Server) checkView(wctx context.Context, v view, control *atomic.Bool, reason chan<- string, modes chan view, log *slog.Logger) {
	tick := time.NewTicker(s.heartbeatInterval())
	defer tick.Stop()
	checked := time.Now()
	mode, refused := v.mode, v.refused
	for {
		select {
		case <-wctx.Done():
			return
		case <-tick.C:
		}
		hctx, cancel := context.WithTimeout(wctx, 10*time.Second)
		stop, m, r, err := v.heartbeat(hctx)
		cancel()
		switch {
		case err != nil:
			// The viewer could not be checked: a short outage is
			// tolerated, a long one ends the view.
			log.Warn("live view not checked", "error", err.Error())
			if time.Since(checked) > watchCheckLimit {
				control.Store(false)
				reason <- watchUnchecked
				return
			}
		case stop == "":
			checked = time.Now()
			if v.guest != "" && (m != mode || r != refused) {
				mode, refused = m, r
				control.Store(m == shareControl)
				select {
				case <-modes:
				default:
				}
				modes <- view{mode: m, refused: r}
			}
		case stop == watchEnded:
			// The connection ended at the control plane: its channels
			// are closing here, and their last output is still to be
			// shown. The view ends with them, or soon.
			control.Store(false)
			select {
			case <-wctx.Done():
			case <-time.After(watchEndGrace):
				reason <- watchEnded
			}
			return
		default:
			control.Store(false)
			reason <- stop
			return
		}
	}
}

func watchEndReason(ctx context.Context) string {
	if ctx.Err() != nil {
		return watchShutdown
	}
	return "expired"
}

func (s *Server) endWatch(mons Monitors, m Monitor, reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mons.MonitorEnd(ctx, m, reason); err != nil {
		s.Log.Warn("could not record the end of a live view", "monitor_id", m.ID, "error", err.Error())
	}
}

// monitorRequest is what the control plane is sent for a live view.
type monitorRequest struct {
	Ticket string `json:"ticket"`
}

// Monitor implements Monitors.
func (c *HTTPControlPlane) Monitor(ctx context.Context, ticket string) (Monitor, error) {
	var m Monitor
	err := c.call(ctx, "/monitors", monitorRequest{Ticket: ticket}, &m)
	return m, err
}

// MonitorHeartbeat implements Monitors.
func (c *HTTPControlPlane) MonitorHeartbeat(ctx context.Context, m Monitor) (string, error) {
	var out struct {
		Continue bool   `json:"continue"`
		Reason   string `json:"reason"`
	}
	if err := c.call(ctx, "/monitors/"+m.ID+"/heartbeat", map[string]string{"org_id": m.OrgID}, &out); err != nil {
		return "", err
	}
	switch {
	case out.Continue:
		return "", nil
	case out.Reason == watchEnded:
		return watchEnded, nil
	default:
		return watchRevoked, nil
	}
}

// MonitorEnd implements Monitors.
func (c *HTTPControlPlane) MonitorEnd(ctx context.Context, m Monitor, reason string) error {
	return c.call(ctx, "/monitors/"+m.ID+"/end", map[string]string{"org_id": m.OrgID, "reason": reason}, nil)
}

// dim is a terminal dimension as sent to the console.
func dim(n int) uint32 {
	if n < 0 || n > 0xffff {
		return 0
	}
	return uint32(n) // #nosec G115 -- bounded above
}

// ShareJoin is an invitee's join the control plane allowed (ADR-0037).
type ShareJoin struct {
	ID             string    `json:"id"`
	OrgID          string    `json:"org_id"`
	ConnectionID   string    `json:"connection_id"`
	UserID         string    `json:"user_id"`
	Username       string    `json:"username"`
	Mode           string    `json:"mode"`
	ControlRefused bool      `json:"control_refused"`
	ExpiresAt      time.Time `json:"expires_at"`
	// RelayURL: another replica holds the connection (ADR-0038).
	RelayURL string `json:"relay_url,omitempty"`
}

// Shares is the part of the control plane that serves session sharing.
type Shares interface {
	// Join redeems a share ticket.
	Join(ctx context.Context, ticket string) (ShareJoin, error)
	// JoinHeartbeat answers "" while the join may go on, with the
	// invitee's mode, otherwise why not.
	JoinHeartbeat(ctx context.Context, j ShareJoin) (stop, mode string, refused bool, err error)
	// JoinEnd reports the end of the join.
	JoinEnd(ctx context.Context, j ShareJoin, reason string) error
}

// Join implements Shares.
func (c *HTTPControlPlane) Join(ctx context.Context, ticket string) (ShareJoin, error) {
	var j ShareJoin
	err := c.call(ctx, "/shares", monitorRequest{Ticket: ticket}, &j)
	return j, err
}

// JoinHeartbeat implements Shares.
func (c *HTTPControlPlane) JoinHeartbeat(ctx context.Context, j ShareJoin) (string, string, bool, error) {
	var out struct {
		Continue       bool   `json:"continue"`
		Mode           string `json:"mode"`
		ControlRefused bool   `json:"control_refused"`
		Reason         string `json:"reason"`
	}
	if err := c.call(ctx, "/shares/"+j.ID+"/heartbeat", map[string]string{"org_id": j.OrgID}, &out); err != nil {
		return "", "", false, err
	}
	if out.Continue {
		return "", out.Mode, out.ControlRefused, nil
	}
	if out.Reason == "" || !validWatchReason(out.Reason) {
		return watchRevoked, "", false, nil
	}
	return out.Reason, "", false, nil
}

// JoinEnd implements Shares.
func (c *HTTPControlPlane) JoinEnd(ctx context.Context, j ShareJoin, reason string) error {
	return c.call(ctx, "/shares/"+j.ID+"/end", map[string]string{"org_id": j.OrgID, "reason": reason}, nil)
}

// validWatchReason reports whether r can be sent to the browser as is.
func validWatchReason(r string) bool {
	if len(r) > 64 {
		return false
	}
	for _, c := range r {
		if (c < 'a' || c > 'z') && c != '_' {
			return false
		}
	}
	return true
}
