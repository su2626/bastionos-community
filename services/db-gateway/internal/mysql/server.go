// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Server accepts MySQL and MariaDB clients.
type Server struct {
	CP    dbcore.ControlPlane
	Vault dbcore.Unwrapper
	// TLS is the gateway's certificate for clients; it is mandatory.
	TLS *tls.Config
	Log *slog.Logger
	// Dial connects to a server (net.Dialer by default; tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// HeartbeatInterval is how often an open connection is reported to the
	// control plane (default 5s).
	HeartbeatInterval time.Duration
	// ControlPlaneLossLimit is how long an open connection survives without
	// any heartbeat answered before the gateway ends it; zero never does.
	ControlPlaneLossLimit time.Duration
	// Upstream is how the link to database servers is protected.
	Upstream dbcore.Upstream
	// ParamValues says whether the records of executions of prepared
	// statements show their parameters' values.
	ParamValues dbcore.ParamValues

	sessions sync.Map // uint32 (the client's connection ID) -> *killTarget
	wg       sync.WaitGroup
}

// killTarget is the server thread behind a connection ID the gateway gave
// a client, for KILL statements sent on another connection.
type killTarget struct {
	mu       sync.Mutex
	org      string
	server   string // address:port
	username string
	thread   uint32
}

// serverVersion is what clients are told before the server is known;
// the server's own version is what SELECT VERSION() returns.
const serverVersion = "8.0.40-BastionOS"

// charsetUTF8MB4 is utf8mb4_general_ci, known to MySQL and MariaDB.
const charsetUTF8MB4 = 45

// Error codes and messages shown to the client. They never say why
// access was refused.
const (
	erAccessDenied = 1045
	erUnknown      = 1105
	erNotSupported = 1235
	// erRefused is ER_SPECIFIC_ACCESS_DENIED_ERROR: a command policy
	// refused the statement (ADR-0034).
	erRefused         = 1227
	erSecureTransport = 3159

	msgTLS         = "BastionOS requires an encrypted connection: use --ssl-mode=REQUIRED (mysql) or --ssl (mariadb)."
	msgUsage       = "Connect as <user>#<account>@<asset> with a connection token from the BastionOS console as the password."
	msgDenied      = "Access denied by BastionOS."
	msgToken       = "The connection token is not valid for this user name: get one from the BastionOS console."
	msgUnavailable = "BastionOS cannot reach the database now. Try again later."
	msgServerAuth  = "BastionOS could not sign in to the database with this account."
	msgChangeUser  = "Changing the user is not allowed through BastionOS: open a new connection."
	msgTooLong     = "Statements over 16 MB cannot be checked by BastionOS's command policies and are refused."
	msgReplication = "Replication is not allowed through BastionOS."
	// msgCommand answers a command of the protocol the gateway neither
	// records nor relays (PT3-DBWIRE-01).
	msgCommand     = "This command of the MySQL protocol is not allowed through BastionOS: send it as SQL."
	handshakeLimit = 1 << 16
)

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

func (s *Server) life() *dbcore.Life {
	return &dbcore.Life{CP: s.CP, Log: s.Log, Protocol: "mysql", HeartbeatInterval: s.HeartbeatInterval,
		ControlPlaneLossLimit: s.ControlPlaneLossLimit}
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, network, addr)
	}
	return targetguard.DialContext(ctx, network, addr)
}

// newID reserves a connection ID for a client.
func (s *Server) newID() (uint32, *killTarget, error) {
	t := &killTarget{}
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, nil, err
		}
		id := binary.LittleEndian.Uint32(b[:]) & 0x7fffffff
		if id == 0 {
			continue
		}
		if _, taken := s.sessions.LoadOrStore(id, t); !taken {
			return id, t, nil
		}
	}
}

// scramble is a random challenge of 20 bytes in 1..127, as servers send.
func scramble() ([]byte, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	for i := range b {
		b[i] = b[i]%127 + 1
	}
	return b, nil
}

// handle serves one client connection.
func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer func() { _ = raw.Close() }()
	client := dbcore.RemoteAddr(raw)
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	id, target, err := s.newID()
	if err != nil {
		return
	}
	defer s.sessions.Delete(id)
	nonce, err := scramble()
	if err != nil {
		return
	}
	hello := greeting{version: serverVersion, connID: id, caps: gatewayCaps, charset: charsetUTF8MB4, status: 2,
		scramble: nonce, plugin: pluginCaching}
	if writePacket(raw, 0, hello.encode()) != nil {
		return
	}
	conn := raw
	p, err := readPacket(conn, handshakeLimit)
	if err != nil {
		return
	}
	resp, err := parseResponse(p.payload)
	if err != nil {
		_ = writePacket(conn, p.seq+1, errPacket(erUnknown, "08S01", "invalid handshake response"))
		return
	}
	if !resp.sslRequest {
		_ = writePacket(conn, p.seq+1, errPacket(erSecureTransport, "HY000", msgTLS))
		return
	}
	tc := tls.Server(raw, s.TLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		s.Log.Info("mysql client TLS handshake failed", "client_address", client, "error", err.Error())
		return
	}
	conn = tc
	if p, err = readPacket(conn, handshakeLimit); err != nil {
		return
	}
	if resp, err = parseResponse(p.payload); err != nil || resp.sslRequest {
		_ = writePacket(conn, p.seq+1, errPacket(erUnknown, "08S01", "invalid handshake response"))
		return
	}
	seq := p.seq + 1
	if !strings.Contains(resp.user, "#") || !strings.Contains(resp.user, "@") {
		_ = writePacket(conn, seq, errPacket(erAccessDenied, "28000", msgUsage))
		return
	}
	token, seq, err := clientToken(conn, resp, seq)
	if err != nil {
		return
	}
	g, err := s.CP.Database(ctx, token, resp.user, client)
	if err != nil {
		switch dbcore.Code(err) {
		case "UNAUTHENTICATED":
			_ = writePacket(conn, seq, errPacket(erAccessDenied, "28000", msgToken))
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			_ = writePacket(conn, seq, errPacket(erAccessDenied, "28000", dbcore.Denied(err, msgDenied)))
		default:
			s.Log.Warn("mysql connection not decided", "client_address", client, "error", err.Error())
			_ = writePacket(conn, seq, errPacket(erUnknown, "HY000", msgUnavailable))
		}
		return
	}
	if dbcore.Unmasked(dbcore.NoteGrant(raw, g), g) {
		// The control plane gives none to a database client (ADR-0108).
		s.Log.Warn("mysql connection refused: masking policies apply, which only the SQL workbench enforces", "client_address", client)
		_ = writePacket(conn, seq, errPacket(erAccessDenied, "28000", msgDenied))
		s.life().End(g, true, dbcore.ReasonMaskedWorkbenchOnly)
		return
	}
	s.session(ctx, conn, g, resp, seq, target, client)
}

// clientToken asks the client for its password, the connection token, in
// clear text inside TLS: caching_sha2_password's full authentication, or
// mysql_clear_password. It returns the sequence number of the next packet
// to the client.
func clientToken(conn net.Conn, resp response, seq byte) (string, byte, error) {
	var ask []byte
	switch resp.plugin {
	case pluginClearText:
		return strings.TrimRight(string(resp.auth), "\x00"), seq, nil
	case pluginCaching:
		ask = []byte{0x01, 0x04} // perform full authentication
	default:
		ask = append(append([]byte{0xfe}, pluginClearText...), 0)
	}
	if err := writePacket(conn, seq, ask); err != nil {
		return "", 0, err
	}
	p, err := readPacket(conn, handshakeLimit)
	if err != nil {
		return "", 0, err
	}
	return strings.TrimRight(string(p.payload), "\x00"), p.seq + 1, nil
}

// session opens the server side for an allowed connection and relays it.
func (s *Server) session(ctx context.Context, conn net.Conn, g dbcore.Grant, resp response, seq byte, target *killTarget, client string) {
	log := s.Log.With("connection_id", g.ID, "client_address", client)
	life := s.life()
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	policies, err := dbcore.NewPolicies(g, dbcore.MySQL)
	if err != nil {
		log.Warn("mysql connection refused: its command policies do not compile", "error", err.Error())
		_ = writePacket(conn, seq, errPacket(erUnknown, "HY000", msgUnavailable))
		life.End(g, true, "command_policy_invalid")
		return
	}
	server, ok, thread, err := s.open(cctx, g, resp)
	if err != nil {
		log.Warn("mysql server connection failed", "address", g.Address, "error", err.Error())
		if errors.Is(err, errServerAuth) || errors.Is(err, errFullAuth) {
			_ = writePacket(conn, seq, errPacket(erAccessDenied, "28000", msgServerAuth))
		} else {
			_ = writePacket(conn, seq, errPacket(erUnknown, "HY000", targetguard.MessageFor(err, msgUnavailable)))
		}
		life.End(g, true, targetguard.Reason(err, "server_unreachable"))
		return
	}
	defer func() { _ = server.Close() }()
	target.mu.Lock()
	target.org, target.server, target.username, target.thread = g.OrgID, net.JoinHostPort(g.Address, strconv.Itoa(g.Port)), g.Username, thread
	target.mu.Unlock()
	if err := writePacket(conn, seq, ok); err != nil {
		life.End(g, true, "client_disconnected")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("mysql connection not started", "error", err.Error())
		life.End(g, true, "control_plane_refused")
		return
	}
	log.Info("mysql session open", "asset", g.AssetName, "account", g.Username, "database", resp.database)

	done := make(chan string, 3)
	var quit atomic.Bool // the client sent COM_QUIT
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go life.Heartbeat(hctx, g, done)
	record := func(it dbcore.CommandItem) bool { return life.Record(g, it) }
	stmts := newPrepared()
	go func() {
		done <- s.fromClient(conn, server, g, policies, record, &quit, stmts)
	}()
	go func() {
		relayServer(conn, server, stmts)
		done <- "server_closed"
	}()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = dbcore.ReasonExpired
		if ctx.Err() != nil {
			reason = "gateway_stopped"
		}
	}
	if reason == "server_closed" && quit.Load() {
		// The server hung up because the client said goodbye: whichever
		// side the gateway saw close first, the client ended the session.
		reason = "client_closed"
	}
	_ = conn.Close()
	_ = server.Close()
	failed := reason != "client_closed" && reason != "server_closed"
	life.End(g, failed, reason)
	log.Info("mysql session closed", "reason", reason)
}

// ClickHouse's MySQL interface (port 9004, ADR-0100) lacks wire
// capabilities whose absence changes nothing on the wire it sends: one
// result set per query (no MULTI_RESULTS, PS_MULTI_RESULTS), no session
// state in its OK packets (SESSION_TRACK; their info is empty, which reads
// the same either way), and column flags on two bytes as Protocol 4.1 has
// them anyway (LONG_FLAG). It names itself in its greeting's version.
const clickHouseOptional = capMultiResults | capPSMultiResults | capSessionTrack | capLongFlag

func isClickHouse(version string) bool { return strings.HasSuffix(version, "-ClickHouse") }

// errServerCaps refuses a server that lacks a protocol feature the client
// was given.
var errServerCaps = errors.New("the database server lacks protocol features of MySQL 5.7 or MariaDB 10.4")

// open connects and signs in to the server of g with the account's
// password; it returns the server's OK packet and its thread ID.
func (s *Server) open(ctx context.Context, g dbcore.Grant, resp response) (net.Conn, []byte, uint32, error) {
	creds, err := s.Upstream.Credentials(ctx, s.Vault, g)
	if err != nil {
		return nil, nil, 0, err
	}
	in, err := s.openWith(ctx, g, resp, creds)
	return in.conn, in.ok, in.thread, err
}

// signedIn is a connection signed in to a server: its OK packet, thread
// ID and version, and how the account signed in (ADR-0139).
type signedIn struct {
	conn     net.Conn
	ok       []byte
	thread   uint32
	version  string
	plugin   string // the authentication plugin the account signed in with
	verified bool   // TLS whose certificate was verified
}

// openWith is open with creds, also giving the server's version: a
// rotation signs in with the password it is given (ADR-0139).
func (s *Server) openWith(ctx context.Context, g dbcore.Grant, resp response, creds dbcore.Credentials) (signedIn, error) {
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, "tcp", addr)
	if err != nil {
		return signedIn{}, err
	}
	in, err := s.signIn(dctx, c, g, resp, creds)
	if err != nil {
		_ = c.Close()
		return signedIn{}, err
	}
	_ = in.conn.SetDeadline(time.Time{})
	return in, nil
}

// signIn reads the server's greeting, protects the link as Upstream says
// and signs in as the account, with the client's database, character set
// and connection attributes. A certificate account presents its client
// certificate, and signs in with no password unless it has one
// (ADR-0090): the server's user then REQUIRE SUBJECT.
func (s *Server) signIn(ctx context.Context, c net.Conn, g dbcore.Grant, resp response, creds dbcore.Credentials) (signedIn, error) {
	password := creds.Password
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	p, err := readPacket(c, handshakeLimit)
	if err != nil {
		return signedIn{}, err
	}
	if len(p.payload) > 0 && p.payload[0] == 0xff {
		return signedIn{}, errors.New("the database server refused the connection: " + errText(p.payload))
	}
	hello, err := parseGreeting(p.payload)
	if err != nil {
		return signedIn{}, err
	}
	given := resp.caps & gatewayCaps &^ capSSL
	need := given & wireCaps
	if isClickHouse(hello.version) {
		need &^= clickHouseOptional
	}
	if hello.caps&need != need {
		return signedIn{}, errServerCaps
	}
	handshake := capProtocol41 | capSecureConnection | capPluginAuth | capPluginAuthLenenc
	caps := (given | handshake) & hello.caps &^ (capSSL | capConnectWithDB)
	if resp.database != "" && hello.caps&capConnectWithDB != 0 {
		caps |= capConnectWithDB
	}
	out := response{caps: caps, maxPacket: resp.maxPacket, charset: resp.charset, user: g.Username,
		database: resp.database, plugin: hello.plugin, attrs: resp.attrs}
	if out.maxPacket == 0 {
		out.maxPacket = maxPayload
	}
	conn := c
	lk := dbcore.LinkPlain
	seq := p.seq + 1
	switch {
	case hello.caps&capSSL != 0:
		req := response{caps: caps | capSSL, maxPacket: out.maxPacket, charset: out.charset, sslRequest: true}
		if err := writePacket(c, seq, req.encode()); err != nil {
			return signedIn{}, err
		}
		seq++
		cfg, link := s.Upstream.TLSConfigWith(g.Address, creds)
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return signedIn{}, err
		}
		conn, lk = tc, link
		out.caps |= capSSL
	case s.Upstream.RequiresTLS():
		return signedIn{}, dbcore.ErrUpstreamTLS
	}
	verified := lk == dbcore.LinkVerified
	if out.auth, err = authData(hello.plugin, hello.scramble, password, verified); err != nil {
		return signedIn{}, err
	}
	if err := writePacket(conn, seq, out.encode()); err != nil {
		return signedIn{}, err
	}
	ok, plugin, err := authenticate(conn, hello.plugin, password, verified)
	if err != nil {
		return signedIn{}, err
	}
	return signedIn{conn: conn, ok: ok, thread: hello.connID, version: hello.version, plugin: plugin, verified: verified}, nil
}

// killStatement is a KILL of a connection or of its query.
var killStatement = regexp.MustCompile(`(?i)^\s*KILL\s+(?:(QUERY|CONNECTION)\s+)?(\d+)\s*;?\s*$`)

// killRewrite turns a KILL of a connection ID the gateway gave a client
// into a KILL of its server thread, when it is the same account on the
// same server as g: clients cancel a query that way, on a new connection.
func (s *Server) killRewrite(q string, g dbcore.Grant) (string, bool) {
	m := killStatement.FindStringSubmatch(q)
	if m == nil {
		return q, false
	}
	id, err := strconv.ParseUint(m[2], 10, 32)
	if err != nil {
		return q, false
	}
	v, ok := s.sessions.Load(uint32(id))
	if !ok {
		return q, false
	}
	t := v.(*killTarget)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.thread == 0 || t.org != g.OrgID || t.username != g.Username || t.server != net.JoinHostPort(g.Address, strconv.Itoa(g.Port)) {
		return q, false
	}
	kind := "CONNECTION" // KILL n ends the connection
	if m[1] != "" {
		kind = strings.ToUpper(m[1])
	}
	return "KILL " + kind + " " + strconv.FormatUint(uint64(t.thread), 10), true
}

// fromClient relays the client's packets to the server. At the start of
// each command it records the text of queries and prepared statements,
// rewrites a KILL of a gateway connection ID, and refuses a change of
// user or replication. Each execution of a prepared statement is recorded
// with the statement's text and its parameters; one that cannot be
// recorded is refused. It returns why it stopped, and sets quit when the
// client ends the session itself.
func (s *Server) fromClient(conn net.Conn, server net.Conn, g dbcore.Grant, policies *dbcore.Policies, record func(dbcore.CommandItem) bool, quit *atomic.Bool, stmts *prepared) string {
	r := bufio.NewReader(conn)
	continued := false
	// refusal is the error the client gets once the rest of a refused
	// command spanning several packets is read; "" otherwise.
	refusal := ""
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "client_closed"
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		first := hdr[3] == 0 && !continued && n > 0
		continued = n == maxPayload
		if refusal != "" && !first {
			if _, err := r.Discard(n); err != nil {
				return "client_closed"
			}
			if !continued {
				if err := writePacket(conn, hdr[3]+1, errPacket(erRefused, "42000", refusal)); err != nil {
					return "client_closed"
				}
				refusal = ""
			}
			continue
		}
		refusal = ""
		if !first {
			if _, err := server.Write(hdr[:]); err != nil {
				return "server_closed"
			}
			if _, err := io.CopyN(server, r, int64(n)); err != nil {
				return "client_closed"
			}
			continue
		}
		cmd, err := r.ReadByte()
		if err != nil {
			return "client_closed"
		}
		switch cmd {
		case comQuit:
			// Said before the server hears it and hangs up in answer.
			quit.Store(true)
			_, _ = server.Write(append(hdr[:], cmd))
			return "client_closed"
		case comChangeUser, comBinlogDump, comBinlogDumpGTID, comRegisterSlave:
			if _, err := r.Discard(n - 1); err != nil {
				return "client_closed"
			}
			msg := msgChangeUser
			if cmd != comChangeUser {
				msg = msgReplication
			}
			if err := writePacket(conn, 1, errPacket(erNotSupported, "42000", msg)); err != nil {
				return "client_closed"
			}
			continue
		case comQuery, comStmtPrepare, comInitDB:
			body := make([]byte, n-1)
			if _, err := io.ReadFull(r, body); err != nil {
				return "client_closed"
			}
			text := string(body)
			if cmd == comInitDB {
				text = "USE `" + strings.ReplaceAll(text, "`", "``") + "`"
			}
			msg := ""
			if strings.TrimSpace(text) != "" {
				// Recorded before the server sees it: a statement that
				// cannot be recorded is refused (ADR-0049).
				item, v := policies.Check(text)
				if !record(item) {
					msg = dbcore.NotRecorded
				} else if cmdpolicy.Refuses(v.Action()) {
					msg = dbcore.Refusal(v.Rule.Name)
				}
			}
			if msg == "" && continued && policies.Denies() {
				// The rest of the text is in the next packets, which the
				// gateway does not hold: it cannot be checked, whatever
				// the first packet holds (blank included).
				msg = msgTooLong
			}
			if msg != "" {
				if continued {
					refusal = msg
					continue
				}
				if err := writePacket(conn, 1, errPacket(erRefused, "42000", msg)); err != nil {
					return "client_closed"
				}
				continue
			}
			if cmd == comQuery && !continued {
				if q, ok := s.killRewrite(text, g); ok {
					body = []byte(q)
				}
			}
			out := append([]byte{cmd}, body...)
			if !continued && len(out) >= maxPayload {
				return "protocol_violation"
			}
			if cmd == comStmtPrepare {
				stmts.expect(text)
			}
			if continued {
				// The command goes on in the next packets: forward it as it came.
				out = append(hdr[:], out...)
			} else {
				out = packet{seq: 0, payload: out}.encode()
			}
			if _, err := server.Write(out); err != nil {
				return "server_closed"
			}
			continue
		case comStmtExecute, comStmtBulkExecute, comStmtSendLongData, comStmtClose, comStmtReset:
			if continued {
				if cmd == comStmtSendLongData {
					// Long data for a parameter, in several packets: the
					// execution records its size as the first packet's.
					if b, err := r.Peek(min(6, n-1)); err == nil && len(b) == 6 {
						stmts.longData(binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint16(b[4:])), n-7)
					}
					break
				}
				if cmd == comStmtExecute || cmd == comStmtBulkExecute {
					// Too large to hold: recorded without its values.
					b, _ := r.Peek(min(4, n-1))
					item := stmts.large(b, n, s.ParamValues)
					if !record(item) {
						refusal = dbcore.NotRecorded
						if _, err := r.Discard(n - 1); err != nil {
							return "client_closed"
						}
						continue
					}
				}
				break
			}
			body := make([]byte, n-1)
			if _, err := io.ReadFull(r, body); err != nil {
				return "client_closed"
			}
			switch cmd {
			case comStmtExecute, comStmtBulkExecute:
				// Recorded before the server sees it (ADR-0049).
				if !record(stmts.execution(cmd, body, s.ParamValues)) {
					if err := writePacket(conn, 1, errPacket(erRefused, "42000", dbcore.NotRecorded)); err != nil {
						return "client_closed"
					}
					continue
				}
			case comStmtSendLongData:
				if len(body) >= 6 {
					stmts.longData(binary.LittleEndian.Uint32(body), int(binary.LittleEndian.Uint16(body[4:])), len(body)-6)
				}
			case comStmtClose:
				if len(body) >= 4 {
					stmts.close(binary.LittleEndian.Uint32(body))
				}
			case comStmtReset:
				if len(body) >= 4 {
					stmts.reset(binary.LittleEndian.Uint32(body))
				}
			}
			if _, err := server.Write(packet{seq: 0, payload: append([]byte{cmd}, body...)}.encode()); err != nil {
				return "server_closed"
			}
			continue
		}
		switch cmd {
		case comStatistics, comPing, comSetOption, comStmtFetch, comResetConnection:
			// Relayed as they are below: they read or change no data.
		case comFieldList:
			// A table's columns: recorded and checked as the SHOW COLUMNS
			// it amounts to, before the server sees it (ADR-0049).
			if continued {
				return "protocol_violation"
			}
			body := make([]byte, n-1)
			if _, err := io.ReadFull(r, body); err != nil {
				return "client_closed"
			}
			table, _, _ := bytes.Cut(body, []byte{0})
			item, v := policies.Check("SHOW COLUMNS FROM `" + strings.ReplaceAll(string(table), "`", "``") + "`")
			msg := ""
			if !record(item) {
				msg = dbcore.NotRecorded
			} else if cmdpolicy.Refuses(v.Action()) {
				msg = dbcore.Refusal(v.Rule.Name)
			}
			if msg != "" {
				if err := writePacket(conn, 1, errPacket(erRefused, "42000", msg)); err != nil {
					return "client_closed"
				}
				continue
			}
			if _, err := server.Write(packet{seq: 0, payload: append([]byte{cmd}, body...)}.encode()); err != nil {
				return "server_closed"
			}
			continue
		default:
			// Any other command (COM_PROCESS_INFO, COM_PROCESS_KILL,
			// COM_REFRESH, COM_DEBUG, COM_SHUTDOWN…) would reach the
			// server unrecorded and unchecked: refused. Each has its SQL
			// statement, which is (PT3-DBWIRE-01).
			if _, err := r.Discard(n - 1); err != nil {
				return "client_closed"
			}
			if continued {
				refusal = msgCommand
				continue
			}
			if err := writePacket(conn, 1, errPacket(erNotSupported, "42000", msgCommand)); err != nil {
				return "client_closed"
			}
			continue
		}
		if _, err := server.Write(append(hdr[:], cmd)); err != nil {
			return "server_closed"
		}
		if _, err := io.CopyN(server, r, int64(n-1)); err != nil {
			return "client_closed"
		}
	}
}
