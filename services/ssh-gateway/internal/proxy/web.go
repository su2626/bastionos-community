// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/relaylink"
)

// Web terminal (EP-SSH-02, ADR-0026, docs/features/SSH-WEB-TERMINAL.md).
//
// The browser opens a WebSocket on WebPath and sends, as its first text
// message, {"type":"start","ticket":…,"cols":…,"rows":…} with a ticket the
// control plane gave the console. The gateway redeems the ticket, which
// decides the connection for the console session that asked for it, and
// opens a terminal and a shell on the target as the account. Binary
// messages then carry the terminal: what the user types one way, what the
// terminal displays the other. Text messages are control messages:
// {"type":"resize","cols":…,"rows":…} and {"type":"broadcast","group":…}
// (ADR-0148) from the browser; {"type":"ready",
// "asset":…,"account":…,"connection":…,"recorded":…},
// {"type":"exit","status":…,"reason":…} and {"type":"error","code":…,
// "message":…} from the gateway.
//
// The terminal is recorded and its command lines are reported as on an
// SSH connection, and it ends the same ways: shell exit, expiry,
// termination by an administrator, gateway shutdown.

// WebPath is where the gateway accepts web terminals.
const WebPath = "/terminal/ws"

// Web terminal limits.
const (
	webStartTimeout = 10 * time.Second
	webReadLimit    = 1 << 20 // a large paste
	webPingInterval = 30 * time.Second
	webWriteTimeout = 30 * time.Second
	defaultCols     = 80
	defaultRows     = 24
)

// webMessage is a control message.
type webMessage struct {
	Type    string `json:"type"`
	Ticket  string `json:"ticket,omitempty"`
	Cols    uint32 `json:"cols,omitempty"`
	Rows    uint32 `json:"rows,omitempty"`
	Status  *int   `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Asset   string `json:"asset,omitempty"`
	Account string `json:"account,omitempty"`
	// Connection and Recorded come with ready: the connection's ID in the
	// history, and whether the session is being recorded.
	Connection string `json:"connection,omitempty"`
	Recorded   *bool  `json:"recorded,omitempty"`
	// Mode, Home and Actions come with the ready of a file browser
	// (webfiles.go): "sftp", the account's home directory, and the
	// actions granted (download, upload).
	Mode    string   `json:"mode,omitempty"`
	Home    string   `json:"home,omitempty"`
	Actions []string `json:"actions,omitempty"`
	// Link comes with the ready of a file browser: the secret by which
	// another file browser of the same user copies from this one
	// (webcopy.go).
	Link string `json:"link,omitempty"`
	// Channel comes with the ready and channel messages of a live view
	// (live.go): the session channel being shown.
	Channel int `json:"channel,omitempty"`
	// Access and ControlRefused come with the ready and access messages of
	// an invitee's view (ADR-0037): observe or control, and whether the
	// owner granted control that the invitee's own access refuses.
	Access         string `json:"access,omitempty"`
	ControlRefused bool   `json:"control_refused,omitempty"`
	// Width, Height and DPI come with the start of a remote desktop
	// (desktop.go): the size of the browser's view, in pixels.
	Width  uint32 `json:"width,omitempty"`
	Height uint32 `json:"height,omitempty"`
	DPI    uint32 `json:"dpi,omitempty"`
	// Outcome comes with the rotation message of a password rotation
	// (rotate.go): succeeded, failed or uncertain, and Reason why.
	Outcome string `json:"outcome,omitempty"`
	// Group comes with a broadcast message of the console (ADR-0148): the
	// broadcast the terminal joined, "" when it left it.
	Group string `json:"group,omitempty"`
}

// WebHandler serves web terminals until ctx ends. origins lists the
// accepted Origin hosts (patterns of path.Match) besides the request's
// own host; a page of another origin cannot open a terminal.
func (s *Server) WebHandler(ctx context.Context, origins []string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+WebPath, func(w http.ResponseWriter, r *http.Request) {
		// A request the relay entry marked came through an access relay
		// (ADR-0043): the control plane opens its ticket only if the
		// session that asked for it came through the same relay. The
		// marker only restricts; a marker that names no relay is refused.
		relay := ""
		if values, marked := r.Header[http.CanonicalHeaderKey(relaylink.EntryHeader)]; marked {
			var id uuid.UUID
			var err error
			if len(values) == 1 {
				id, err = uuid.Parse(values[0])
			}
			if len(values) != 1 || err != nil {
				s.Log.Info("web terminal refused: unreadable relay marker")
				http.Error(w, "not available from outside", http.StatusForbidden)
				return
			}
			relay = id.String()
		}
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: origins})
		if err != nil {
			s.Log.Info("web terminal refused", "error", err.Error())
			return // Accept answered
		}
		s.webTerminal(ctx, ws, relay)
	})
	return mux
}

// ServeWeb serves web terminals on ln until ctx ends, then ends the open
// ones and waits for them.
func (s *Server) ServeWeb(ctx context.Context, ln net.Listener, origins []string) error {
	var open sync.WaitGroup
	h := s.WebHandler(ctx, origins)
	hs := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			open.Add(1)
			defer open.Done()
			if s.Gate != nil {
				// A web terminal is counted while it is open, not its
				// HTTP connection, which may stay open idle (ADR-0059).
				if s.Gate.Draining() {
					http.Error(w, "the gateway is stopping", http.StatusServiceUnavailable)
					return
				}
				defer s.Gate.Track()()
			}
			h.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	var closing <-chan struct{}
	if s.Gate != nil {
		closing = s.Gate.Closing()
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-closing:
			// No new connection; open terminals go on until ctx ends.
			_ = hs.Shutdown(context.WithoutCancel(ctx))
			<-ctx.Done()
		}
		_ = hs.Close()
	}()
	err := hs.Serve(ln)
	open.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func sendControl(ctx context.Context, ws *websocket.Conn, m webMessage) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, b)
}

// refuseWeb tells the browser what it may know about a refusal and closes.
func refuseWeb(ws *websocket.Conn, code, msg string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = sendControl(ctx, ws, webMessage{Type: "error", Code: code, Message: msg})
	_ = ws.Close(websocket.StatusPolicyViolation, code)
}

// webRefusal maps a control plane refusal to what the browser is told.
func webRefusal(err error) (string, string) {
	switch c := Code(err); c {
	case "UNAUTHENTICATED":
		return c, "The terminal link expired or was already used. Open the terminal again."
	case "MFA_ENROLL_REQUIRED":
		return c, msgEnroll
	case "ACCESS_DENIED":
		if AssetFrozen(err) {
			return "ASSET_FROZEN", msgAssetFrozen
		}
		return c, msgDenied
	case "TARGET_NOT_FOUND":
		return c, msgNotFound
	case "NO_SECRET":
		return c, msgNoSecret
	default:
		return "UNAVAILABLE", msgUnavailable
	}
}

func webSize(n, def uint32) uint32 {
	if n == 0 {
		return def
	}
	return min(n, 10000)
}

// webTerminal runs one web terminal.
// relay is the access relay the browser came through, "" from inside:
// through a relay, only a terminal or a file browser opens, never a live
// view or a shared session.
func (s *Server) webTerminal(ctx context.Context, ws *websocket.Conn, relay string) {
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(webReadLimit)
	sctx, cancel := context.WithTimeout(ctx, webStartTimeout)
	typ, data, err := ws.Read(sctx)
	cancel()
	var start webMessage
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &start) != nil || (start.Type != "start" && start.Type != "watch" && start.Type != "join") ||
		start.Ticket == "" {
		refuseWeb(ws, "BAD_REQUEST", "The terminal did not start.")
		return
	}
	if relay != "" && start.Type != "start" {
		s.Log.Info("web view refused: came through an access relay", "relay_id", relay, "type", start.Type)
		refuseWeb(ws, "ACCESS_DENIED", msgDenied)
		return
	}
	if start.Type == "watch" {
		s.webWatch(ctx, ws, start.Ticket)
		return
	}
	if start.Type == "join" {
		s.webJoin(ctx, ws, start.Ticket)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	g, err := s.CP.Terminal(rctx, start.Ticket, relay)
	cancel()
	if err != nil {
		code, msg := webRefusal(err)
		s.Log.Info("web terminal refused", "code", Code(err), "error", err.Error())
		refuseWeb(ws, code, msg)
		return
	}
	log := s.Log.With("connection_id", g.ID, "channel", 1)
	files, exec, desktop := g.Mode == "sftp", g.Mode == "exec", isDesktopMode(g.Mode)
	rotate := g.Mode == "rotate"
	if g.Mode == ProtocolTelnet {
		// A Telnet terminal is a shell on a target reached by Telnet
		// (ADR-0074).
		g.Protocol = ProtocolTelnet
	}
	telnet := g.Protocol == ProtocolTelnet
	switch {
	case g.Mode != "" && g.Mode != "ssh" && g.Mode != ProtocolTelnet && !files && !exec && !desktop && !rotate,
		exec && strings.TrimSpace(g.Command) == "", telnet && (files || exec || desktop || rotate):
		s.end(g, true, "control_plane_refused")
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	case files && !g.May("download") && !g.May("upload"):
		s.end(g, true, "files_not_allowed")
		refuseWeb(ws, "ACCESS_DENIED", msgDenied)
		return
	case !files && !g.May("connect"):
		// Without connect the decision allows files only: a shell, a
		// command or a desktop is refused.
		s.end(g, true, "shell_not_allowed")
		refuseWeb(ws, "ACCESS_DENIED", msgDenied)
		return
	}
	if rotate {
		// A rotation runs passwd, not what a person types: no command
		// line to check, nothing recorded (rotate.go).
		s.webRotate(ctx, ws, g, log)
		return
	}
	if desktop {
		// Command policies read command lines; a desktop has none.
		cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
		defer cancel()
		s.webDesktop(cctx, ctx, ws, g, start, log)
		return
	}
	policy, err := cmdpolicy.Compile(g.CommandPolicies)
	if err != nil {
		log.Error("command policies unreadable: web terminal refused", "error", err.Error())
		s.end(g, true, "command_policy_invalid")
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	var (
		t  *target   // an SSH target: files and commands need it
		sh shellConn // what the shell runs on
	)
	if telnet {
		sh, err = s.connectTelnet(cctx, g)
	} else if t, err = s.connect(cctx, g); err == nil {
		sh = t
	}
	if err != nil {
		reason, code, msg := connectFailure(err)
		log.Warn("target connection failed", "protocol", g.Protocol, "error", err.Error())
		s.end(g, true, reason)
		refuseWeb(ws, code, msg)
		return
	}
	defer func() { _ = sh.Close() }()
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("ssh connection start refused", "error", err.Error())
		s.end(g, true, "control_plane_refused")
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	if files {
		// Files leave no screen recording; each operation is reported.
		life, endLife := context.WithCancel(context.Background())
		defer endLife()
		reason := s.webFiles(cctx, ctx, life, ws, t, g, log)
		s.end(g, false, reason)
		fctx, fcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer fcancel()
		_ = sendControl(fctx, ws, webMessage{Type: "exit", Reason: reason})
		_ = ws.Close(websocket.StatusNormalClosure, reason)
		log.Info("web file browser ended", "reason", reason)
		return
	}
	var rec ChannelRecording
	// finish closes and reports the recording once the run ends, without
	// waiting for the browser to answer the closing handshake.
	finish := func() {}
	if s.Recorder != nil {
		if rec, err = s.Recorder.Begin(cctx, g, 1); err != nil {
			log.Error("session recording unavailable: web terminal refused", "error", err.Error())
			s.end(g, true, "recording_unavailable")
			refuseWeb(ws, "RECORDING_UNAVAILABLE", msgRecording)
			return
		}
		finish = sync.OnceFunc(rec.Finish)
		defer finish()
	}
	cmds := newCommandLog(1, commandReporter(s.CP, g, log), policy)
	cmds.holdFor(s.CP, g, log)
	cmds.notify = func(msg string) {
		wctx, cancel := context.WithTimeout(context.Background(), webWriteTimeout)
		defer cancel()
		_ = ws.Write(wctx, websocket.MessageBinary, []byte(msg))
	}
	// Reads end only once the exit message is sent: a read whose context
	// ends closes the WebSocket.
	life, endLife := context.WithCancel(context.Background())
	defer endLife()
	var (
		reason string
		status *int
	)
	if exec {
		reason, status = s.webExec(cctx, ctx, life, ws, t, g, rec, cmds, log)
	} else {
		reason, status = s.webShell(cctx, ctx, life, ws, sh, g, rec, cmds, start, log)
	}
	finish()
	s.end(g, false, reason)
	fctx, fcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer fcancel()
	_ = sendControl(fctx, ws, webMessage{Type: "exit", Status: status, Reason: reason})
	_ = ws.Close(websocket.StatusNormalClosure, reason)
	log.Info("web terminal ended", "reason", reason)
}

// webExec runs the command of an ad hoc run (ADR-0035) on the target,
// without a terminal or input, and relays its output until it ends. The
// command is checked against the command policies and reported before it
// runs, and its exit status after. It returns why the connection ended and
// the command's exit status, when the target sent one.
func (s *Server) webExec(cctx, ctx context.Context, life context.Context, ws *websocket.Conn, t *target, g Grant, rec ChannelRecording,
	cmds *commandLog, log *slog.Logger) (string, *int) {
	done := make(chan string, 10)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)
	go func() { // the browser leaving ends the command
		for {
			if _, _, err := ws.Read(life); err != nil {
				done <- "client_disconnected"
				return
			}
		}
	}()
	// While the command is being opened, whatever ends the connection (a
	// termination, expiry, shutdown, the browser leaving) closes the
	// target, which unblocks the requests that open it.
	setup := make(chan struct{})
	endSetup := sync.OnceFunc(func() { close(setup) })
	defer endSetup()
	setupReason := make(chan string, 1)
	go func() {
		select {
		case r := <-done:
			setupReason <- r
			_ = t.Close()
		case <-cctx.Done():
			_ = t.Close()
		case <-setup:
		}
	}()
	ended := func(def string) string {
		select {
		case r := <-setupReason:
			return r
		default:
		}
		if cctx.Err() != nil {
			if ctx.Err() != nil {
				return "gateway_shutdown"
			}
			return "expired"
		}
		return def
	}
	fail := func(code, msg string) (string, *int) {
		if r := ended(""); r != "" {
			return r, nil
		}
		_ = sendControl(cctx, ws, webMessage{Type: "error", Code: code, Message: msg})
		return "target_closed", nil
	}

	if err := cmds.Exec(g.Command); err != nil {
		var denied *deniedError
		if errors.As(err, &denied) {
			_ = sendControl(cctx, ws, webMessage{Type: "error", Code: "COMMAND_REFUSED", Message: denied.Error()})
			return "command_refused", nil
		}
		log.Error("command record failed: command refused", "error", err.Error())
		return fail("UNAVAILABLE", msgUnavailable)
	}
	tch, treqs, err := t.OpenChannel("session", nil)
	if err != nil {
		log.Warn("the target refused the session", "error", err.Error())
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	defer func() { _ = tch.Close() }()
	if rec != nil {
		rec.Size(defaultCols, defaultRows)
		if err := rec.Start(g.Command); err != nil {
			return fail("RECORDING_UNAVAILABLE", msgRecording)
		}
	}
	var exit atomic.Pointer[int]
	reqsDone := make(chan struct{})
	go func() { // exit-status, exit-signal
		defer close(reqsDone)
		for r := range treqs {
			if r.Type == "exit-status" {
				var p struct{ Status uint32 }
				if ssh.Unmarshal(r.Payload, &p) == nil {
					st := int(min(p.Status, 255))
					exit.Store(&st)
					if err := cmds.Exit(p.Status); err != nil {
						log.Warn("could not record the exit status of the command", "error", err.Error())
					}
				}
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	if ok, err := tch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{g.Command})); err != nil || !ok {
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	_ = tch.CloseWrite() // no input: a command that reads it sees its end
	endSetup()
	if r := ended(""); r != "" {
		return r, nil
	}
	isRecorded := rec != nil
	if err := sendControl(cctx, ws, webMessage{Type: "ready", Mode: "exec", Asset: g.AssetName, Account: g.Username, Connection: g.ID,
		Recorded: &isRecorded}); err != nil {
		return "client_disconnected", nil
	}

	var outputs sync.WaitGroup
	output := func(src func() ([]byte, error)) {
		defer outputs.Done()
		var w io.Writer = writerFunc(func(p []byte) (int, error) {
			wctx, cancel := context.WithTimeout(life, webWriteTimeout)
			defer cancel()
			if err := ws.Write(wctx, websocket.MessageBinary, p); err != nil {
				return 0, err
			}
			return len(p), nil
		})
		if rec != nil {
			w = &recorded{dst: w, rec: rec}
		}
		for {
			p, err := src()
			if len(p) > 0 {
				if _, werr := w.Write(p); werr != nil {
					_ = tch.Close()
					if errors.Is(werr, errRecordingWrite) {
						log.Error("command ended: record failed", "error", werr.Error())
						done <- "target_closed"
					} else {
						done <- "client_disconnected"
					}
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	outputs.Add(2)
	go output(chunks(tch))
	go output(chunks(tch.Stderr()))
	go func() {
		outputs.Wait()
		// The exit status follows the end of the output.
		select {
		case <-reqsDone:
		case <-time.After(5 * time.Second):
		}
		done <- "command_ended"
	}()
	go func() { _ = t.Wait(); done <- "target_closed" }()

	var reason string
	select {
	case reason = <-setupReason: // taken while the command was opening
	case reason = <-done:
	case <-cctx.Done():
	}
	reason = ended(reason)
	stopHeartbeat()
	_ = tch.Close()
	_ = t.Close()
	outputs.Wait()
	<-reqsDone
	return reason, exit.Load()
}

// webShell opens the terminal and the shell on the target and relays them
// until one side ends. It returns why the connection ended and the exit
// status of the shell, when the target sent one.
func (s *Server) webShell(cctx, ctx, life context.Context, ws *websocket.Conn, t shellConn, g Grant, rec ChannelRecording,
	cmds *commandLog, start webMessage, log *slog.Logger) (string, *int) {
	done := make(chan string, 10)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)

	// While the shell is being opened, whatever ends the terminal (a
	// termination, expiry, shutdown, the browser leaving) closes the
	// target, which unblocks the requests that open it.
	setup := make(chan struct{})
	endSetup := sync.OnceFunc(func() { close(setup) })
	defer endSetup()
	setupReason := make(chan string, 1)
	go func() {
		select {
		case r := <-done:
			setupReason <- r
			_ = t.Close()
		case <-cctx.Done():
			_ = t.Close()
		case <-setup:
		}
	}()
	endedBy := func(ctx context.Context) string {
		select {
		case r := <-setupReason:
			return r
		default:
		}
		if cctx.Err() != nil {
			if ctx.Err() != nil {
				return "gateway_shutdown"
			}
			return "expired"
		}
		return ""
	}
	fail := func(code, msg string) (string, *int) {
		if r := endedBy(ctx); r != "" {
			return r, nil
		}
		_ = sendControl(cctx, ws, webMessage{Type: "error", Code: code, Message: msg})
		return "target_closed", nil
	}

	// What the user types, and resizes. Reading starts now so that a
	// browser that leaves is noticed; input waits for the shell.
	var (
		tch     ssh.Channel
		running bool // set before started is closed
		started = make(chan struct{})
	)
	begin := sync.OnceFunc(func() { close(started) })
	defer begin()
	go func() {
		for {
			typ, data, err := ws.Read(life)
			if err != nil {
				done <- "client_disconnected"
				return
			}
			<-started
			if !running {
				return
			}
			if typ == websocket.MessageBinary {
				if _, err := (typed{dst: tch, log: cmds}).Write(data); err != nil {
					done <- "target_closed"
					return
				}
				continue
			}
			var m webMessage
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			if m.Type == "broadcast" {
				// The console sends what is typed in one terminal to the
				// others of the group as ordinary keys (ADR-0148): the
				// group only marks the lines reported meanwhile.
				if !cmds.Broadcast(m.Group) {
					log.Warn("broadcast group refused", "group_length", len(m.Group))
				}
				continue
			}
			if m.Type != "resize" || m.Cols == 0 || m.Rows == 0 {
				continue
			}
			c, r := min(m.Cols, 10000), min(m.Rows, 10000)
			if rec != nil {
				if err := rec.Resize(int(c), int(r)); err != nil {
					_ = tch.Close()
					done <- "target_closed"
					return
				}
			}
			cmds.Resize(c)
			_, _ = tch.SendRequest("window-change", false, ssh.Marshal(struct{ Cols, Rows, Width, Height uint32 }{c, r, 0, 0}))
		}
	}()

	tch, treqs, err := t.OpenChannel("session", nil)
	if err != nil {
		log.Warn("the target refused the session", "error", err.Error())
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	defer func() { _ = tch.Close() }()
	cols, rows := webSize(start.Cols, defaultCols), webSize(start.Rows, defaultRows)
	pty := ssh.Marshal(struct {
		Term          string
		Cols, Rows    uint32
		Width, Height uint32
		Modes         string
	}{"xterm-256color", cols, rows, 0, 0, "\x00"})
	if rec != nil {
		rec.Size(int(cols), int(rows))
	}
	cmds.Terminal(cols)
	if ok, err := tch.SendRequest("pty-req", true, pty); err != nil || !ok {
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	if rec != nil {
		if err := rec.Start(""); err != nil {
			return fail("RECORDING_UNAVAILABLE", msgRecording)
		}
	}
	if ok, err := tch.SendRequest("shell", true, nil); err != nil || !ok {
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	endSetup()
	isRecorded := rec != nil
	if err := sendControl(cctx, ws, webMessage{Type: "ready", Asset: g.AssetName, Account: g.Username, Connection: g.ID, Recorded: &isRecorded}); err != nil {
		return "client_disconnected", nil
	}
	running = true
	begin()
	// Invitees with control type here too (ADR-0037), one write at a time
	// with the user, under the same command policies.
	takeInput(rec, func(guest string, p []byte, may func() bool) error { return cmds.TypedBy(tch, p, guest, may) })

	var exit atomic.Pointer[int]
	reqsDone := make(chan struct{})
	go func() { // exit-status, exit-signal
		defer close(reqsDone)
		for r := range treqs {
			if r.Type == "exit-status" {
				var p struct{ Status uint32 }
				if ssh.Unmarshal(r.Payload, &p) == nil {
					st := int(min(p.Status, 255))
					exit.Store(&st)
				}
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	var outputs sync.WaitGroup
	output := func(src func() ([]byte, error), terminal bool) {
		// One writer per stream; websocket writes are safe concurrently.
		var dst writerFunc = func(p []byte) (int, error) {
			// A browser that reads nothing for this long is gone.
			wctx, cancel := context.WithTimeout(life, webWriteTimeout)
			defer cancel()
			if err := ws.Write(wctx, websocket.MessageBinary, p); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		var w io.Writer = dst
		if rec != nil {
			w = &recorded{dst: w, rec: rec}
		}
		if terminal {
			w = displayed{dst: w, log: cmds}
		}
		for {
			p, err := src()
			if len(p) > 0 {
				if _, werr := w.Write(p); werr != nil {
					_ = tch.Close()
					if errors.Is(werr, errCommandReport) || errors.Is(werr, errRecordingWrite) {
						// Nothing more runs unrecorded.
						log.Error("terminal ended: record failed", "error", werr.Error())
						done <- "target_closed"
					} else {
						done <- "client_disconnected"
					}
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	outputs.Add(2)
	go func() {
		defer outputs.Done()
		output(chunks(tch), true)
		// The exit status follows the end of the output: closing the
		// channel at once could lose it.
		select {
		case <-reqsDone:
		case <-time.After(5 * time.Second):
		}
		done <- "target_closed"
	}()
	go func() {
		defer outputs.Done()
		output(chunks(tch.Stderr()), false)
	}()
	go func() { // keep proxies from closing an idle terminal
		tick := time.NewTicker(webPingInterval)
		defer tick.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-tick.C:
			}
			pctx, cancel := context.WithTimeout(life, 15*time.Second)
			err := ws.Ping(pctx)
			cancel()
			if err != nil && hctx.Err() == nil {
				done <- "client_disconnected"
				return
			}
		}
	}()
	go func() { _ = t.Wait(); done <- "target_closed" }()

	var reason string
	select {
	case reason = <-setupReason: // taken while the shell was opening
	case reason = <-done:
	case <-cctx.Done():
		reason = "expired"
		if ctx.Err() != nil {
			reason = "gateway_shutdown"
		}
	}
	stopHeartbeat()
	_ = tch.Close()
	_ = t.Close()
	outputs.Wait() // the recording holds everything shown before it ends
	<-reqsDone     // the exit status, when the target sent it
	return reason, exit.Load()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func chunks(r io.Reader) func() ([]byte, error) {
	buf := make([]byte, 32*1024)
	return func() ([]byte, error) {
		n, err := r.Read(buf)
		return buf[:n], err
	}
}
