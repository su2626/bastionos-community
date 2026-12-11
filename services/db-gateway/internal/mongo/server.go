// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package mongo relays MongoDB clients through the database gateway
// (ADR-0064): TLS from the client, a connection token as the password of
// a PLAIN sign-in, SCRAM with the account's password from OpenBao to the
// server, each command recorded and checked against command policies
// before the server sees it.
package mongo

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Modes of the link to MongoDB servers. A server speaks TLS on its port or
// does not: the gateway cannot prefer it.
const (
	// UpstreamOff connects without TLS. SCRAM never sends the password.
	UpstreamOff = "off"
	// UpstreamRequire connects with TLS, without verifying the server's
	// certificate.
	UpstreamRequire = dbcore.UpstreamRequire
	// UpstreamVerifyFull connects with TLS and verifies the certificate
	// for the asset's address.
	UpstreamVerifyFull = dbcore.UpstreamVerifyFull
)

// Server accepts MongoDB clients.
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
	// Upstream is how the link to servers is protected: Mode is
	// UpstreamOff (when empty), UpstreamRequire or UpstreamVerifyFull.
	Upstream dbcore.Upstream

	wg       sync.WaitGroup
	requests atomic.Int32 // IDs of the gateway's own messages
	conns    atomic.Int32 // connectionId of the gateway's hello
}

// Error codes of the server's errors the gateway answers with.
const (
	codeUnauthorized         = 13
	codeAuthenticationFailed = 18
	codeHostUnreachable      = 6
	codeProtocol             = 17 // ProtocolError
)

// What clients are told. Refusals never say why access was refused.
const (
	msgTLS         = "BastionOS requires an encrypted connection: use mongosh --tls (or tls=true in the connection string)."
	msgUsage       = "Sign in with authMechanism PLAIN and authSource $external, as <user>#<account>@<asset>, with a connection token from the BastionOS console as the password."
	msgNoAuth      = "Command requires authentication"
	msgDenied      = "Access denied by BastionOS."
	msgToken       = "The connection token is not valid for this user name: get one from the BastionOS console."
	msgUnavailable = "BastionOS cannot reach the database now. Try again later."
	msgServerAuth  = "BastionOS could not sign in to the database with this account."
	msgChangeUser  = "Changing the user is not allowed through BastionOS: open a new connection."
	msgTooLarge    = "Messages over 48 MB are not relayed by BastionOS."
	msgProtocol    = "The message could not be read by BastionOS."
	msgOpCode      = "BastionOS relays OP_MSG commands only; compression is not supported."
	msgTxnAborted  = "Transaction aborted by BastionOS: one of its commands was refused."
	// authAttempts is how many commands other than hello a client may
	// send before it signs in.
	authAttempts = 16
	// authIdle is how long a client that has not signed in may stay
	// silent. A driver's monitoring connection, which never signs in,
	// sends a hello every ten seconds.
	authIdle = time.Minute
	// wireVersion is the maxWireVersion of the gateway's hello before
	// sign-in (MongoDB 6.0): the server is not known yet.
	wireVersion = 17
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
	return &dbcore.Life{CP: s.CP, Log: s.Log, Protocol: "mongodb", HeartbeatInterval: s.HeartbeatInterval,
		ControlPlaneLossLimit: s.ControlPlaneLossLimit}
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, network, addr)
	}
	return targetguard.DialContext(ctx, network, addr)
}

// nextID is the requestID of a message of the gateway.
func (s *Server) nextID() int32 {
	return s.requests.Add(1) & 0x3FFFFFFF
}

// bufferedConn reads through a reader that may hold bytes already read.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// errorDoc is a command's error, as a server answers it.
func errorDoc(code int32, msg string) []byte {
	names := map[int32]string{codeUnauthorized: "Unauthorized", codeAuthenticationFailed: "AuthenticationFailed",
		codeHostUnreachable: "HostUnreachable", codeProtocol: "ProtocolError"}
	b, _ := bson.Marshal(bson.D{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: msg},
		{Key: "code", Value: code}, {Key: "codeName", Value: names[code]}})
	return b
}

// answer is the reply to a client's message: an OP_REPLY for an OP_QUERY,
// an OP_MSG otherwise; nil when the client asked for none (moreToCome).
func (s *Server) answer(h header, flags uint32, doc []byte) []byte {
	if h.opCode == opQuery {
		return encodeReply(s.nextID(), h.requestID, doc)
	}
	if flags&flagMoreToCome != 0 {
		return nil
	}
	return encodeMsg(s.nextID(), h.requestID, 0, doc)
}

func write(w io.Writer, b []byte) error {
	if b == nil {
		return nil
	}
	_, err := w.Write(b)
	return err
}

// signIn is how a client asked to sign in.
type signIn struct {
	user, token string
	h           header // its saslStart, to be answered
	flags       uint32
	client      bson.Raw // the driver's metadata of its first hello
}

// handle serves one client connection.
func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer func() { _ = raw.Close() }()
	client := dbcore.RemoteAddr(raw)
	_ = raw.SetDeadline(time.Now().Add(authIdle))
	br := bufio.NewReader(raw)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 { // not a TLS handshake record
		// A client without TLS is told why, in its own terms.
		if h, b, err := readMessage(br, maxAuthMessage); err == nil {
			flags := uint32(0)
			if h.opCode == opMsg {
				if m, err := parseMsg(b); err == nil {
					flags = m.flags
				}
			}
			_ = write(raw, s.answer(h, flags, errorDoc(codeUnauthorized, msgTLS)))
		}
		return
	}
	tc := tls.Server(&bufferedConn{Conn: raw, r: br}, s.TLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		s.Log.Info("mongodb client TLS handshake failed", "client_address", client, "error", err.Error())
		return
	}
	cr := bufio.NewReader(tc)
	// Until the session starts, nothing else watches ctx: a monitoring
	// connection that never signs in would keep the gateway from stopping.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	in, ok := s.awaitSignIn(tc, cr)
	if !ok || !stop() {
		return
	}
	fail := func(code int32, msg string) {
		_ = write(tc, s.answer(in.h, in.flags, errorDoc(code, msg)))
	}
	if !strings.Contains(in.user, "#") || !strings.Contains(in.user, "@") {
		fail(codeAuthenticationFailed, msgUsage)
		return
	}
	g, err := s.CP.Database(ctx, in.token, in.user, client)
	if err != nil {
		switch dbcore.Code(err) {
		case "UNAUTHENTICATED":
			fail(codeAuthenticationFailed, msgToken)
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			fail(codeAuthenticationFailed, dbcore.Denied(err, msgDenied))
		default:
			s.Log.Warn("mongodb connection not decided", "client_address", client, "error", err.Error())
			fail(codeHostUnreachable, msgUnavailable)
		}
		return
	}
	s.session(ctx, tc, cr, g, in, client)
}

// isHello reports whether a command is a hello, under one of its names.
func isHello(name string) (hello, legacy bool) {
	switch name {
	case "hello":
		return true, false
	case "isMaster", "ismaster":
		return true, true
	}
	return false, false
}

// awaitSignIn answers a client until it signs in with PLAIN; it reports
// false when the connection must end. hello is answered by the gateway
// for as long as the client keeps asking: a driver's monitoring
// connection never signs in.
func (s *Server) awaitSignIn(conn net.Conn, r *bufio.Reader) (signIn, bool) {
	var meta bson.Raw
	for tries := 0; tries < authAttempts; {
		_ = conn.SetDeadline(time.Now().Add(authIdle))
		h, b, err := readMessage(r, maxAuthMessage)
		if err != nil {
			return signIn{}, false
		}
		var body bson.Raw
		var flags uint32
		switch h.opCode {
		case opQuery:
			q, err := parseQuery(b)
			if err != nil || !strings.HasSuffix(q.collection, ".$cmd") {
				return signIn{}, false
			}
			body = q.doc
		case opMsg:
			m, err := parseMsg(b)
			if err != nil {
				_ = write(conn, s.answer(h, 0, errorDoc(codeProtocol, msgProtocol)))
				return signIn{}, false
			}
			body, flags = m.body, m.flags
		default:
			return signIn{}, false
		}
		name := commandName(body)
		var reply []byte
		if hello, legacy := isHello(name); hello {
			if meta == nil {
				if v, err := body.LookupErr("client"); err == nil {
					meta, _ = v.DocumentOK()
				}
			}
			reply = s.preHello(legacy)
		} else {
			tries++
			switch name {
			case "saslStart":
				if h.opCode != opMsg {
					return signIn{}, false
				}
				in, msg := parsePlain(body)
				if msg == "" {
					in.h, in.flags, in.client = h, flags, meta
					return in, true
				}
				reply = errorDoc(codeAuthenticationFailed, msg)
			case "ping", "endSessions":
				reply, _ = bson.Marshal(bson.D{{Key: "ok", Value: 1.0}})
			default:
				reply = errorDoc(codeUnauthorized, msgNoAuth)
			}
		}
		if write(conn, s.answer(h, flags, reply)) != nil {
			return signIn{}, false
		}
	}
	return signIn{}, false
}

// parsePlain reads saslStart with the PLAIN mechanism in $external; it
// returns the error to answer when the client cannot sign in with it.
func parsePlain(body bson.Raw) (signIn, string) {
	mech, _ := body.Lookup("mechanism").StringValueOK()
	db, _ := body.Lookup("$db").StringValueOK()
	if mech != "PLAIN" || db != "$external" {
		return signIn{}, msgUsage
	}
	_, payload, ok := body.Lookup("payload").BinaryOK()
	if !ok {
		return signIn{}, msgUsage
	}
	// authzid NUL authcid NUL password
	parts := strings.SplitN(string(payload), "\x00", 3)
	if len(parts) != 3 || parts[1] == "" || (parts[0] != "" && parts[0] != parts[1]) {
		return signIn{}, msgUsage
	}
	return signIn{user: parts[1], token: parts[2]}, ""
}

// preHello is the gateway's hello before sign-in: a standalone server of
// MongoDB 6.0, without compression, whose mechanisms are not offered (a
// client must choose PLAIN).
func (s *Server) preHello(legacy bool) []byte {
	primary := "isWritablePrimary"
	if legacy {
		primary = "ismaster"
	}
	b, _ := bson.Marshal(bson.D{
		{Key: "helloOk", Value: true},
		{Key: primary, Value: true},
		{Key: "maxBsonObjectSize", Value: int32(maxDocument)},
		{Key: "maxMessageSizeBytes", Value: int32(maxMessage)},
		{Key: "maxWriteBatchSize", Value: int32(100000)},
		{Key: "localTime", Value: bson.NewDateTimeFromTime(time.Now())},
		{Key: "logicalSessionTimeoutMinutes", Value: int32(30)},
		{Key: "connectionId", Value: s.conns.Add(1)},
		{Key: "minWireVersion", Value: int32(0)},
		{Key: "maxWireVersion", Value: int32(wireVersion)},
		{Key: "readOnly", Value: false},
		{Key: "ok", Value: 1.0},
	})
	return b
}

// topology are the fields of a server's hello that would send a driver
// to other servers, around the gateway, or that belong to the server's
// own connection: they are left out of the hello clients get.
var topology = map[string]bool{
	"hosts": true, "passives": true, "arbiters": true, "setName": true, "setVersion": true,
	"primary": true, "me": true, "tags": true, "electionId": true, "lastWrite": true,
	"topologyVersion": true, "secondary": true, "arbiterOnly": true, "hidden": true,
	"compression": true, "saslSupportedMechs": true, "speculativeAuthenticate": true,
	"$clusterTime": true, "operationTime": true, "isWritablePrimary": true, "ismaster": true,
	"localTime": true,
}

// postHello is the hello clients get once signed in: the server's, as
// a standalone server (or a mongos), at the current time.
func postHello(server bson.Raw, legacy bool) []byte {
	primary := "isWritablePrimary"
	if legacy {
		primary = "ismaster"
	}
	d := bson.D{{Key: "helloOk", Value: true}, {Key: primary, Value: true},
		{Key: "localTime", Value: bson.NewDateTimeFromTime(time.Now())}}
	elems, _ := server.Elements()
	for _, e := range elems {
		if topology[e.Key()] || e.Key() == "helloOk" {
			continue
		}
		d = append(d, bson.E{Key: e.Key(), Value: e.Value()})
	}
	b, _ := bson.Marshal(d)
	return b
}

// session opens the server side for an allowed connection and relays it.
func (s *Server) session(ctx context.Context, conn net.Conn, cr *bufio.Reader, g dbcore.Grant, in signIn, client string) {
	log := s.Log.With("connection_id", g.ID, "client_address", client)
	life := s.life()
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	fail := func(code int32, msg string) {
		_ = write(conn, s.answer(in.h, in.flags, errorDoc(code, msg)))
	}
	policies, err := dbcore.NewPolicies(g, dbcore.MongoDB)
	if err != nil {
		log.Warn("mongodb connection refused: its command policies do not compile", "error", err.Error())
		fail(codeHostUnreachable, msgUnavailable)
		life.End(g, true, "command_policy_invalid")
		return
	}
	server, sr, hello, err := s.open(cctx, g, in.client)
	if err != nil {
		log.Warn("mongodb server connection failed", "address", g.Address, "error", err.Error())
		if errors.Is(err, errServerAuth) {
			fail(codeAuthenticationFailed, msgServerAuth)
		} else {
			fail(codeHostUnreachable, targetguard.MessageFor(err, msgUnavailable))
		}
		life.End(g, true, targetguard.Reason(err, "server_unreachable"))
		return
	}
	defer func() { _ = server.Close() }()
	ok, _ := bson.Marshal(bson.D{{Key: "conversationId", Value: int32(1)}, {Key: "done", Value: true},
		{Key: "payload", Value: bson.Binary{Data: []byte{}}}, {Key: "ok", Value: 1.0}})
	if err := write(conn, s.answer(in.h, in.flags, ok)); err != nil {
		life.End(g, true, "client_disconnected")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("mongodb connection not started", "error", err.Error())
		life.End(g, true, "control_plane_refused")
		return
	}
	log.Info("mongodb session open", "asset", g.AssetName, "account", g.Username)

	done := make(chan string, 3)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go life.Heartbeat(hctx, g, done)
	rl := &relay{
		s: s, client: conn, cr: cr, server: server, sr: sr,
		hello:    hello,
		policies: policies,
		record:   func(it dbcore.CommandItem) bool { return life.Record(g, it) },
		replace:  map[int32][]byte{},
		aborted:  map[string]bool{},
	}
	go func() { done <- rl.fromClient() }()
	go func() { done <- rl.toClient() }()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = dbcore.ReasonExpired
		if ctx.Err() != nil {
			reason = "gateway_stopped"
		}
	}
	_ = conn.Close()
	_ = server.Close()
	failed := reason != "client_closed" && reason != "server_closed"
	life.End(g, failed, reason)
	log.Info("mongodb session closed", "reason", reason)
}

// relay carries one session. Each reply names the request it answers
// (responseTo): a refusal is written as soon as the command is read,
// whatever the server is still answering.
type relay struct {
	s      *Server
	client net.Conn
	cr     *bufio.Reader
	server net.Conn
	sr     *bufio.Reader
	hello  bson.Raw // the server's hello, at sign-in

	mu sync.Mutex // the client's side, and replace

	policies *dbcore.Policies
	record   func(dbcore.CommandItem) bool
	// replace holds the gateway's answer to requests whose server reply
	// the client must not get: a commitTransaction sent as an abort.
	replace map[int32][]byte
	// aborted are the transactions (session and number) of which a
	// command was refused. Owned by fromClient.
	aborted map[string]bool
}

func (rl *relay) toClientWrite(b []byte) error {
	if b == nil {
		return nil
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	_, err := rl.client.Write(b)
	return err
}

// gatewayRefusal is the error of a command the gateway never relays:
// another sign-in, whose account would bypass the decision.
func gatewayRefusal(name string) string {
	switch name {
	case "saslStart", "saslContinue", "authenticate", "logout", "copydbsaslstart", "copydbgetnonce":
		return msgChangeUser
	}
	return ""
}

// txnKey names the transaction a command belongs to, "" for none.
func txnKey(body bson.Raw) string {
	lsid, err := body.LookupErr("lsid", "id")
	if err != nil {
		return ""
	}
	n, ok := body.Lookup("txnNumber").AsInt64OK()
	if !ok {
		return ""
	}
	if ac, ok := body.Lookup("autocommit").BooleanOK(); !ok || ac {
		return ""
	}
	_, id, _ := lsid.BinaryOK()
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], uint64(n)) // #nosec G115 -- a key, not arithmetic
	return string(id) + string(nb[:])
}

// fromClient reads the client's messages, records and checks each
// command, then sends it to the server or answers it. It returns why it
// stopped.
func (rl *relay) fromClient() string {
	for {
		h, b, err := readMessage(rl.cr, maxMessage)
		if err != nil {
			switch {
			case errors.Is(err, errTooLarge):
				_ = rl.toClientWrite(rl.s.answer(h, 0, errorDoc(codeProtocol, msgTooLarge)))
				return "command_too_large"
			case errors.Is(err, errProtocol):
				return "protocol_violation"
			}
			return "client_closed"
		}
		switch h.opCode {
		case opMsg:
		case opQuery:
			// An older driver's hello; nothing else is relayed this way.
			q, err := parseQuery(b)
			if err != nil {
				return "protocol_violation"
			}
			reply := errorDoc(codeProtocol, msgOpCode)
			if hello, legacy := isHello(commandName(q.doc)); hello && strings.HasSuffix(q.collection, ".$cmd") {
				reply = postHello(rl.hello, legacy)
			}
			if rl.toClientWrite(rl.s.answer(h, 0, reply)) != nil {
				return "client_closed"
			}
			continue
		default:
			_ = rl.toClientWrite(encodeMsg(rl.s.nextID(), h.requestID, 0, errorDoc(codeProtocol, msgOpCode)))
			return "protocol_violation"
		}
		m, err := parseMsg(b)
		if err != nil {
			_ = rl.toClientWrite(rl.s.answer(h, 0, errorDoc(codeProtocol, msgProtocol)))
			return "protocol_violation"
		}
		name := commandName(m.body)
		if hello, legacy := isHello(name); hello {
			if rl.toClientWrite(rl.s.answer(h, m.flags, postHello(rl.hello, legacy))) != nil {
				return "client_closed"
			}
			continue
		}
		if msg := gatewayRefusal(name); msg != "" {
			if rl.toClientWrite(rl.s.answer(h, m.flags, errorDoc(codeUnauthorized, msg))) != nil {
				return "client_closed"
			}
			continue
		}
		// Recorded before the server sees it: a command that cannot be
		// recorded is refused (ADR-0049).
		item := commandRecord(m)
		text, _ := render(m)
		v := rl.policies.Verdict(text, &item)
		refusal := ""
		switch {
		case !rl.record(item):
			refusal = dbcore.NotRecorded
		case cmdpolicy.Refuses(v.Action()):
			refusal = dbcore.Refusal(v.Rule.Name)
		}
		txn := txnKey(m.body)
		if refusal != "" {
			if txn != "" {
				// The transaction is aborted on the server at once: its
				// session is not bound to this connection, and a commit
				// from another one must not keep the other commands.
				rl.aborted[txn] = true
				if _, err := rl.server.Write(rl.abortNow(m)); err != nil {
					return "server_closed"
				}
			}
			if rl.toClientWrite(rl.s.answer(h, m.flags, errorDoc(codeUnauthorized, refusal))) != nil {
				return "client_closed"
			}
			continue
		}
		out := b
		if name == "abortTransaction" {
			delete(rl.aborted, txn)
		}
		if name == "commitTransaction" && txn != "" && rl.aborted[txn] {
			// A command of the transaction was refused: the others must
			// not be committed without it. The server aborts it; the
			// client is told why.
			delete(rl.aborted, txn)
			out = rl.abort(h, m)
		}
		if _, err := rl.server.Write(out); err != nil {
			return "server_closed"
		}
	}
}

// abortDoc is the abortTransaction of the transaction of m.
func abortDoc(m msg) []byte {
	d := bson.D{{Key: "abortTransaction", Value: int32(1)}}
	for _, k := range []string{"lsid", "txnNumber", "autocommit", "$clusterTime", "apiVersion", "apiStrict", "apiDeprecationErrors"} {
		if v, err := m.body.LookupErr(k); err == nil {
			d = append(d, bson.E{Key: k, Value: v})
		}
	}
	d = append(d, bson.E{Key: "$db", Value: "admin"})
	body, _ := bson.Marshal(d)
	return body
}

// abort is the abortTransaction sent in place of the commitTransaction
// m, under the same requestID; the client gets msgTxnAborted in place of
// the server's reply.
func (rl *relay) abort(h header, m msg) []byte {
	rl.mu.Lock()
	rl.replace[h.requestID] = errorDoc(codeUnauthorized, msgTxnAborted)
	rl.mu.Unlock()
	return encodeMsg(h.requestID, 0, m.flags&^(flagChecksum|flagMoreToCome), abortDoc(m))
}

// abortNow is an abortTransaction of the gateway's own for the
// transaction of m, whose reply the client never sees. When the
// transaction had not started on the server, the server answers an error,
// dropped as well. Its requestID is negative, which drivers do not use,
// so that it does not take the place of one of the client's.
func (rl *relay) abortNow(m msg) []byte {
	id := -1 - rl.s.nextID()
	rl.mu.Lock()
	rl.replace[id] = nil
	rl.mu.Unlock()
	return encodeMsg(id, 0, 0, abortDoc(m))
}

// toClient copies the server's replies to the client, whole and
// unchanged, but for those the gateway answers in their place. It
// returns why it stopped.
func (rl *relay) toClient() string {
	for {
		h, b, err := readMessage(rl.sr, maxMessage+maxDocument)
		if err != nil {
			if errors.Is(err, errTooLarge) || errors.Is(err, errProtocol) {
				return "protocol_violation"
			}
			return "server_closed"
		}
		if h.opCode != opMsg {
			return "protocol_violation"
		}
		rl.mu.Lock()
		local, ok := rl.replace[h.responseTo]
		if ok {
			delete(rl.replace, h.responseTo)
			b = nil
			if local != nil {
				b = encodeMsg(rl.s.nextID(), h.responseTo, 0, local)
			}
		}
		if b != nil {
			_, err = rl.client.Write(b)
		}
		rl.mu.Unlock()
		if err != nil {
			return "client_closed"
		}
	}
}
