// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/drain"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Server accepts PostgreSQL clients.
type Server struct {
	CP    ControlPlane
	Vault Unwrapper
	// TLS is the gateway's certificate for clients; it is mandatory.
	TLS *tls.Config
	Log *slog.Logger
	// Dial connects to a server (net.Dialer by default; tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// HeartbeatInterval is how often an open connection is reported to the
	// control plane, which answers whether to terminate it (default 5s).
	HeartbeatInterval time.Duration
	// ControlPlaneLossLimit is how long an open connection survives without
	// any heartbeat answered before the gateway ends it; zero never does.
	ControlPlaneLossLimit time.Duration
	// Upstream is how the link to database servers is protected.
	Upstream Upstream
	// ParamValues says whether the records of executions of prepared
	// statements show their parameters' values.
	ParamValues dbcore.ParamValues

	cancels sync.Map // backendKey -> cancelTarget
	wg      sync.WaitGroup
}

// Messages shown to the client. They never say why access was refused.
const (
	msgTLS         = "BastionOS requires an encrypted connection: use sslmode=require (or prefer)."
	msgUsage       = "Connect as <user>#<account>@<asset> with a connection token from the BastionOS console as the password."
	msgDenied      = "Access denied by BastionOS."
	msgToken       = "The connection token is not valid for this user name: get one from the BastionOS console."
	msgUnavailable = "BastionOS cannot reach the database now. Try again later."
	msgReplication = "Replication connections are not allowed through BastionOS."
	msgTerminated  = "The connection was ended by a BastionOS administrator."
)

// SQLSTATE codes of the gateway's refusals.
const (
	stateAuth       = "28P01" // invalid_password
	stateAuthSpec   = "28000" // invalid_authorization_specification
	stateUnavail    = "08001" // sqlclient_unable_to_establish_sqlconnection
	stateAdminEnded = "57P01" // admin_shutdown
	stateProtocol   = "08P01" // protocol_violation
)

// backendKey is the process ID and secret a client sends to cancel.
type backendKey struct{ pid, secret uint32 }

// cancelTarget is where a cancel request of a client goes.
type cancelTarget struct {
	addr   string
	tls    bool
	key    []byte // the server's own BackendKeyData body
	dialer func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Serve accepts clients on ln until ctx ends, then waits for open
// connections to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, drain.ErrDraining) {
				s.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(ctx, c)
		}()
	}
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// refuse sends a fatal error to the client.
func refuse(w io.Writer, state, text string) {
	_, _ = w.Write(errorMessage(state, text).encode())
}

// handle serves one client connection.
func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer func() { _ = raw.Close() }()
	client := dbcore.RemoteAddr(raw)
	// The startup must be done within a minute.
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	conn := raw
	encrypted := false
	var params map[string]string
	for params == nil {
		code, body, err := readStartup(conn)
		if err != nil {
			return
		}
		switch code {
		case sslRequestCode:
			if encrypted {
				return
			}
			if _, err := conn.Write([]byte{'S'}); err != nil {
				return
			}
			tc := tls.Server(raw, s.TLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				s.Log.Info("postgresql client TLS handshake failed", "client_address", client, "error", err.Error())
				return
			}
			conn, encrypted = tc, true
		case gssEncRequest:
			if _, err := conn.Write([]byte{'N'}); err != nil {
				return
			}
		case cancelRequest:
			s.cancel(ctx, body)
			return
		case protocolVersion3:
			if !encrypted {
				refuse(conn, stateAuthSpec, msgTLS)
				return
			}
			p, err := startupParams(body)
			if err != nil {
				refuse(conn, stateProtocol, "invalid startup message")
				return
			}
			params = p
		default:
			refuse(conn, stateProtocol, "unsupported protocol version "+strconv.FormatUint(uint64(code>>16), 10)+"."+strconv.FormatUint(uint64(code&0xffff), 10))
			return
		}
	}
	if r, ok := params["replication"]; ok && r != "false" && r != "off" && r != "no" && r != "0" {
		refuse(conn, stateAuthSpec, msgReplication)
		return
	}
	user := params["user"]
	if !strings.Contains(user, "#") || !strings.Contains(user, "@") {
		refuse(conn, stateAuthSpec, msgUsage)
		return
	}
	// The token is the password, asked in clear text inside TLS.
	if _, err := conn.Write(authMessage(authCleartext, nil).encode()); err != nil {
		return
	}
	m, err := readMessage(conn, 4096)
	if err != nil || m.typ != 'p' {
		return
	}
	token := strings.TrimRight(string(m.body), "\x00")
	g, err := s.CP.Database(ctx, token, user, client)
	if err != nil {
		switch Code(err) {
		case "UNAUTHENTICATED":
			refuse(conn, stateAuth, msgToken)
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			refuse(conn, stateAuthSpec, msgDenied)
		default:
			s.Log.Warn("postgresql connection not decided", "client_address", client, "error", err.Error())
			refuse(conn, stateUnavail, msgUnavailable)
		}
		return
	}
	if dbcore.Unmasked(dbcore.NoteGrant(raw, g), g) {
		// The control plane gives none to a database client (ADR-0108).
		s.Log.Warn("postgresql connection refused: masking policies apply, which only the SQL workbench enforces", "client_address", client)
		refuse(conn, stateAuthSpec, msgDenied)
		s.end(g, true, dbcore.ReasonMaskedWorkbenchOnly)
		return
	}
	s.session(ctx, conn, g, params, client)
}

// session opens the server side for an allowed connection and relays it.
func (s *Server) session(ctx context.Context, conn net.Conn, g Grant, params map[string]string, client string) {
	log := s.Log.With("connection_id", g.ID, "client_address", client)
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	policies, err := dbcore.NewPolicies(g, dbcore.PostgreSQL)
	if err != nil {
		log.Warn("postgresql connection refused: its command policies do not compile", "error", err.Error())
		refuse(conn, stateUnavail, msgUnavailable)
		s.end(g, true, "command_policy_invalid")
		return
	}
	server, target, err := s.open(cctx, g, params)
	if err != nil {
		log.Warn("postgresql server connection failed", "address", g.Address, "error", err.Error())
		if errors.Is(err, errServerAuth) {
			refuse(conn, stateAuthSpec, "BastionOS could not sign in to the database with this account.")
		} else {
			refuse(conn, stateUnavail, msgUnavailable)
		}
		s.end(g, true, "server_unreachable")
		return
	}
	defer func() { _ = server.Close() }()
	br := bufio.NewReader(server)

	// Forward the server's parameters until ReadyForQuery; the client gets
	// the gateway's own cancel key.
	if _, err := conn.Write(authMessage(authOK, nil).encode()); err != nil {
		s.end(g, true, "client_disconnected")
		return
	}
	var key backendKey
	for {
		m, err := readMessage(br, maxMessage)
		if err != nil {
			s.end(g, true, "server_closed")
			return
		}
		switch m.typ {
		case 'K':
			key, err = s.register(target, m.body)
			if err != nil {
				s.end(g, true, "internal_error")
				return
			}
			defer s.cancels.Delete(key)
			m.body = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, key.pid), key.secret)
		case 'E':
			log.Info("postgresql server refused the session", "error", errorText(m.body))
			_, _ = conn.Write(m.encode())
			s.end(g, true, "server_refused")
			return
		}
		if _, err := conn.Write(m.encode()); err != nil {
			s.end(g, true, "client_disconnected")
			return
		}
		if m.typ == 'Z' {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("postgresql connection not started", "error", err.Error())
		refuse(conn, stateUnavail, msgUnavailable)
		s.end(g, true, "control_plane_refused")
		return
	}
	log.Info("postgresql session open", "asset", g.AssetName, "account", g.Username, "database", params["database"])

	done := make(chan string, 3)
	var quit atomic.Bool // the client sent Terminate
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.life().Heartbeat(hctx, g, done)
	life := s.life()
	record := func(it CommandItem) bool { return life.Record(g, it) }
	prepared := newStatements()
	go func() {
		done <- s.fromClient(conn, server, policies, record, &quit, prepared)
	}()
	go func() {
		toClient(conn, br, prepared)
		done <- "server_closed"
	}()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = ReasonExpired
		if ctx.Err() != nil {
			reason = "gateway_stopped"
		}
	}
	if reason == "server_closed" && quit.Load() {
		// The server hung up because the client said goodbye: whichever
		// side the gateway saw close first, the client ended the session.
		reason = "client_closed"
	}
	if reason == ReasonTerminated {
		refuse(conn, stateAdminEnded, msgTerminated)
	}
	_ = conn.Close()
	_ = server.Close()
	failed := reason != "client_closed" && reason != "server_closed"
	s.end(g, failed, reason)
	log.Info("postgresql session closed", "reason", reason)
}

// open connects and signs in to the server of g with the account's
// credential, forwarding the client's startup parameters.
func (s *Server) open(ctx context.Context, g Grant, params map[string]string) (net.Conn, cancelTarget, error) {
	creds, err := s.Upstream.Credentials(ctx, s.Vault, g)
	if err != nil {
		return nil, cancelTarget{}, err
	}
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, "tcp", addr)
	if err != nil {
		return nil, cancelTarget{}, err
	}
	conn, lk, err := s.serverTLS(dctx, c, g.Address, creds)
	if err != nil {
		_ = c.Close()
		return nil, cancelTarget{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	out := [][2]string{{"user", g.Username}}
	if db := params["database"]; db != "" {
		out = append(out, [2]string{"database", db})
	}
	for _, k := range []string{"application_name", "client_encoding", "DateStyle", "TimeZone", "extra_float_digits", "options"} {
		if v, ok := params[k]; ok {
			out = append(out, [2]string{k, v})
		}
	}
	if _, err := conn.Write(startupMessage(out)); err != nil {
		_ = conn.Close()
		return nil, cancelTarget{}, err
	}
	// A clear-text password goes only to a server whose certificate was
	// verified: an unverified link may lead anywhere.
	if err := authenticate(conn, g.Username, creds.Password, lk == dbcore.LinkVerified); err != nil {
		_ = conn.Close()
		return nil, cancelTarget{}, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, cancelTarget{addr: addr, tls: lk != dbcore.LinkPlain, dialer: s.dial}, nil
}

// serverTLS asks the server for TLS and protects the link as Upstream
// says: in prefer, a server without TLS is used in clear and its
// certificate is not verified; require refuses a server without TLS;
// verify-full also verifies the certificate for host. The client
// certificate of creds, if any, is presented (ADR-0090).
func (s *Server) serverTLS(ctx context.Context, c net.Conn, host string, creds dbcore.Credentials) (net.Conn, dbcore.Link, error) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(codeMessage(sslRequestCode, nil)); err != nil {
		return nil, dbcore.LinkPlain, err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return nil, dbcore.LinkPlain, err
	}
	switch b[0] {
	case 'N':
		if s.Upstream.RequiresTLS() {
			return nil, dbcore.LinkPlain, dbcore.ErrUpstreamTLS
		}
		return c, dbcore.LinkPlain, nil
	case 'S':
		cfg, lk := s.Upstream.TLSConfigWith(host, creds)
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, dbcore.LinkPlain, err
		}
		return tc, lk, nil
	}
	return nil, dbcore.LinkPlain, errProtocol
}

// register gives a session the gateway's own cancel key, so that a cancel
// request reaches its server with the server's key.
func (s *Server) register(t cancelTarget, serverKey []byte) (backendKey, error) {
	if len(serverKey) < 8 {
		return backendKey{}, errProtocol
	}
	t.key = append([]byte(nil), serverKey...)
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return backendKey{}, err
		}
		k := backendKey{pid: binary.BigEndian.Uint32(b[:4]) & 0x7fffffff, secret: binary.BigEndian.Uint32(b[4:])}
		if _, taken := s.cancels.LoadOrStore(k, t); !taken {
			return k, nil
		}
	}
}

// cancel forwards a client's cancel request to its server.
func (s *Server) cancel(ctx context.Context, body []byte) {
	if len(body) != 8 {
		return
	}
	v, ok := s.cancels.Load(backendKey{pid: binary.BigEndian.Uint32(body[:4]), secret: binary.BigEndian.Uint32(body[4:])})
	if !ok {
		return
	}
	t := v.(cancelTarget)
	dctx, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	c, err := t.dialer(dctx, "tcp", t.addr)
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	conn := c
	if t.tls {
		host, _, _ := net.SplitHostPort(t.addr)
		tc, lk, err := s.serverTLS(dctx, c, host, dbcore.Credentials{})
		if err != nil || lk == dbcore.LinkPlain {
			return
		}
		conn = tc
	}
	_, _ = conn.Write(codeMessage(cancelRequest, t.key))
}

// fromClient relays the client's messages to the server, handing the text
// of Query and Parse messages to statements. A statement a command policy
// refuses is replaced by one the server refuses with the policy's name, so
// that its error comes in its place among the server's answers, pipelined
// messages included (ADR-0034). Each Bind, one execution of a prepared
// statement, is recorded too, with the statement's text and its
// parameters; an execution that cannot be recorded ends the connection
// before the server sees it. It returns why it stopped, and sets quit
// when the client ends the session itself.
func (s *Server) fromClient(conn net.Conn, server net.Conn, policies *dbcore.Policies, record func(CommandItem) bool, quit *atomic.Bool, prepared *statements) string {
	r := bufio.NewReader(conn)
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "client_closed"
		}
		n := int(binary.BigEndian.Uint32(hdr[1:]))
		if n < 4 {
			return "protocol_violation"
		}
		switch hdr[0] {
		case 'Q', 'P':
			if n-4 > maxMessage*64 {
				return "protocol_violation"
			}
			body := make([]byte, n-4)
			if _, err := io.ReadFull(r, body); err != nil {
				return "client_closed"
			}
			m := message{typ: hdr[0], body: body}
			q := statement(m)
			if m.typ == 'P' {
				name, _, _ := bytes.Cut(body, []byte{0})
				if !prepared.parse(string(name), q) {
					return "protocol_violation"
				}
			} else if !prepared.sync() {
				return "protocol_violation"
			}
			if strings.TrimSpace(q) != "" {
				// Recorded before the server sees it: a statement that
				// cannot be recorded is refused (ADR-0049).
				item, v := policies.Check(q)
				msg := ""
				if !record(item) {
					msg = dbcore.NotRecorded
				} else if cmdpolicy.Refuses(v.Action()) {
					msg = dbcore.Refusal(v.Rule.Name)
				}
				if msg != "" {
					body = refused(m, msg)
					binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)+4)) // #nosec G115 -- a few hundred bytes
				}
			}
			if _, err := server.Write(append(hdr[:], body...)); err != nil {
				return "server_closed"
			}
			continue
		case 'B':
			if reason := s.bind(r, server, hdr, n-4, prepared, record); reason != "" {
				return reason
			}
			continue
		case 'C':
			// Close of a prepared statement ('S') frees its name.
			if n-4 <= maxMessage {
				body := make([]byte, n-4)
				if _, err := io.ReadFull(r, body); err != nil {
					return "client_closed"
				}
				if len(body) > 1 && body[0] == 'S' {
					name, _, _ := bytes.Cut(body[1:], []byte{0})
					if !prepared.close(string(name)) {
						return "protocol_violation"
					}
				}
				if _, err := server.Write(append(hdr[:], body...)); err != nil {
					return "server_closed"
				}
				continue
			}
		case 'S':
			if !prepared.sync() {
				return "protocol_violation"
			}
		case 'X':
			// Said before the server hears it and hangs up in answer.
			quit.Store(true)
		}
		if _, err := server.Write(hdr[:]); err != nil {
			return "server_closed"
		}
		if _, err := io.CopyN(server, r, int64(n-4)); err != nil {
			return "client_closed"
		}
		if hdr[0] == 'X' {
			return "client_closed"
		}
	}
}

// maxPrepared is how many prepared statements a connection may hold at
// once through the gateway.
const maxPrepared = 10000

// statements are a connection's prepared statements: their text by name
// ("" is the unnamed statement) once the server accepted them, and the
// Parse and Close messages it has not answered yet. A Parse the server
// refuses (a name already in use, an error earlier in the same pipeline)
// leaves the statement it had in place.
type statements struct {
	mu        sync.Mutex
	committed map[string]string
	pending   []pendingOp
}

// pendingOp is a message whose answer is awaited: Parse, Close of a
// statement, or a Sync or Query, which ends a pipeline.
type pendingOp struct {
	kind       byte // 'P', 'C' or 'S'
	name, text string
}

func newStatements() *statements { return &statements{committed: map[string]string{}} }

// maxPending is how many messages may await the server's answer.
const maxPending = 1 << 20

// parse, close and sync note a message sent to the server; false is a
// connection over its limits.
func (p *statements) parse(name, q string) bool {
	return p.add(pendingOp{kind: 'P', name: name, text: q})
}

func (p *statements) close(name string) bool { return p.add(pendingOp{kind: 'C', name: name}) }

func (p *statements) sync() bool { return p.add(pendingOp{kind: 'S'}) }

func (p *statements) add(op pendingOp) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) >= maxPending {
		return false
	}
	if _, ok := p.committed[op.name]; op.kind == 'P' && !ok && len(p.committed) >= maxPrepared {
		return false
	}
	p.pending = append(p.pending, op)
	return true
}

// answer follows the server's answer of type t: ParseComplete commits the
// oldest Parse awaited, CloseComplete the oldest Close; an error drops
// those of its pipeline, which the server skipped; ReadyForQuery ends it.
func (p *statements) answer(t byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	first := func(kind byte) int {
		for i, op := range p.pending {
			if op.kind == kind {
				return i
			}
			if op.kind == 'S' {
				break
			}
		}
		return -1
	}
	switch t {
	case '1':
		if i := first('P'); i >= 0 {
			p.committed[p.pending[i].name] = p.pending[i].text
			p.pending = slices.Delete(p.pending, i, i+1)
		}
	case '3':
		if i := first('C'); i >= 0 {
			delete(p.committed, p.pending[i].name)
			p.pending = slices.Delete(p.pending, i, i+1)
		}
	case 'E':
		p.pending = slices.Delete(p.pending, 0, p.syncAt())
	case 'Z':
		if i := p.syncAt(); i < len(p.pending) {
			p.pending = slices.Delete(p.pending, 0, i+1)
		} else {
			p.pending = p.pending[:0]
		}
	}
}

// syncAt is the position of the first Sync awaited, or len(pending).
func (p *statements) syncAt() int {
	for i, op := range p.pending {
		if op.kind == 'S' {
			return i
		}
	}
	return len(p.pending)
}

// lookup returns the text an execution of name runs: the last Parse of it
// awaited (one the server refuses makes it skip the execution too, in the
// same pipeline), else the one it accepted. masked is set when one of the
// statements it may be names a credential, or none is known.
func (p *statements) lookup(name string) (q string, known, masked bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q, known = p.committed[name]
	masked = known && dbcore.NamesCredential(q)
	for _, op := range p.pending {
		if op.kind == 'P' && op.name == name {
			q, known = op.text, true
			masked = masked || dbcore.NamesCredential(op.text)
		}
	}
	return q, known, masked || !known
}

// toClient relays the server's messages to the client, following the
// answers to Parse and Close.
func toClient(conn net.Conn, br *bufio.Reader, prepared *statements) {
	w := bufio.NewWriterSize(conn, 32<<10)
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			_ = w.Flush()
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[1:]))
		if n < 4 {
			return
		}
		prepared.answer(hdr[0])
		if _, err := w.Write(hdr[:]); err != nil {
			return
		}
		if _, err := io.CopyN(w, br, int64(n-4)); err != nil {
			_ = w.Flush()
			return
		}
		if br.Buffered() == 0 {
			if err := w.Flush(); err != nil {
				return
			}
		}
	}
}

// bind records one Bind of n bytes, whose header is hdr, then relays it.
// It returns why the connection must end, or "".
func (s *Server) bind(r *bufio.Reader, server net.Conn, hdr [5]byte, n int, prepared *statements, record func(CommandItem) bool) string {
	var body []byte
	note := ""
	if n <= maxMessage*64 {
		body = make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return "client_closed"
		}
	} else {
		// Too large to hold: the names are read, the values are not
		// recorded, and the rest is relayed as it comes.
		head, err := r.Peek(min(n, r.Size()))
		if err != nil && len(head) == 0 {
			return "client_closed"
		}
		body = head
		note = fmt.Sprintf("not recorded (a message of %d bytes)", n)
	}
	stmt, params, ok := bindParams(body)
	if !ok && note == "" {
		return "protocol_violation"
	}
	q, known, masked := prepared.lookup(stmt)
	if !known {
		// Prepared otherwise (PREPARE in SQL, recorded as a statement):
		// its values are masked, since it may name a credential.
		q = fmt.Sprintf("-- prepared statement %q, not prepared through BastionOS", stmt)
	}
	if strings.TrimSpace(q) != "" {
		if note != "" {
			params = nil
		}
		execution := dbcore.Execution
		if masked {
			execution = dbcore.ExecutionMasked
		}
		if !record(execution(q, params, dbcore.PostgreSQL, s.ParamValues, note)) {
			// No unrecorded execution: the server never sees it, and the
			// client sees the connection end (ADR-0049).
			return "statement_not_recorded"
		}
	}
	if note == "" {
		if _, err := server.Write(append(hdr[:], body...)); err != nil {
			return "server_closed"
		}
		return ""
	}
	if _, err := server.Write(hdr[:]); err != nil {
		return "server_closed"
	}
	if _, err := io.CopyN(server, r, int64(n)); err != nil {
		return "client_closed"
	}
	return ""
}

// life reports the connection's life to the control plane.
func (s *Server) life() *dbcore.Life {
	return &dbcore.Life{CP: s.CP, Log: s.Log, Protocol: "postgresql", HeartbeatInterval: s.HeartbeatInterval,
		ControlPlaneLossLimit: s.ControlPlaneLossLimit}
}

func (s *Server) end(g Grant, failed bool, reason string) { s.life().End(g, failed, reason) }
