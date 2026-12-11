// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package redis relays Redis and Valkey clients through the database
// gateway (ADR-0060): TLS from the client, a connection token as the
// password, the account's password from OpenBao to the server, each
// command recorded and checked against command policies before the
// server sees it.
package redis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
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

// Modes of the link to Redis servers. Redis has no STARTTLS: a server
// speaks TLS on its port or does not, so the gateway cannot prefer it.
const (
	// UpstreamOff connects without TLS (Redis's own default).
	UpstreamOff = "off"
	// UpstreamRequire connects with TLS, without verifying the server's
	// certificate.
	UpstreamRequire = dbcore.UpstreamRequire
	// UpstreamVerifyFull connects with TLS and verifies the certificate
	// for the asset's address.
	UpstreamVerifyFull = dbcore.UpstreamVerifyFull
)

// Server accepts Redis and Valkey clients.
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

	wg sync.WaitGroup
}

// What clients are told. Refusals never say why access was refused.
const (
	msgTLS         = "ERR BastionOS requires an encrypted connection: use redis-cli --tls (or a rediss:// URL)."
	msgUsage       = "WRONGPASS Sign in as <user>#<account>@<asset> with a connection token from the BastionOS console as the password (AUTH <user> <token>)."
	msgNoAuth      = "NOAUTH Authentication required."
	msgHelloNoAuth = "NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO <proto> AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time"
	msgNoProto     = "NOPROTO unsupported protocol version"
	msgDenied      = "WRONGPASS Access denied by BastionOS."
	msgToken       = "WRONGPASS The connection token is not valid for this user name: get one from the BastionOS console."
	msgUnavailable = "ERR BastionOS cannot reach the database now. Try again later."
	msgServerAuth  = "WRONGPASS BastionOS could not sign in to the database with this account."
	msgChangeUser  = "ERR Changing the user is not allowed through BastionOS: open a new connection."
	msgReplication = "ERR Replication is not allowed through BastionOS."
	msgClientReply = "ERR CLIENT REPLY is not supported through BastionOS."
	msgReset       = "ERR RESET is not supported through BastionOS: open a new connection."
	msgTooLarge    = "ERR Commands over 64 MB are not relayed by BastionOS."
	msgProtocol    = "ERR Protocol error: the command could not be read."
	msgExecAbort   = "EXECABORT Transaction discarded because of previous errors."
	// authAttempts is how many commands a client may send before it signs in.
	authAttempts = 16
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
	return &dbcore.Life{CP: s.CP, Log: s.Log, Protocol: "redis", HeartbeatInterval: s.HeartbeatInterval,
		ControlPlaneLossLimit: s.ControlPlaneLossLimit}
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, network, addr)
	}
	return targetguard.DialContext(ctx, network, addr)
}

// bufferedConn reads through a reader that may hold bytes already read.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// writeError writes an error reply; msg starts with its code.
func writeError(w io.Writer, msg string) error {
	_, err := io.WriteString(w, "-"+oneLine(msg)+"\r\n")
	return err
}

// oneLine keeps a message on one line, as a RESP error must be.
func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// signIn is how a client asked to sign in.
type signIn struct {
	user, token string
	hello       bool   // HELLO <proto> AUTH ..., else AUTH
	proto       []byte // HELLO's protocol version
	name        []byte // HELLO's SETNAME, if any
}

// handle serves one client connection.
func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer func() { _ = raw.Close() }()
	client := dbcore.RemoteAddr(raw)
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	br := bufio.NewReader(raw)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 { // not a TLS handshake record
		_ = writeError(raw, msgTLS)
		return
	}
	tc := tls.Server(&bufferedConn{Conn: raw, r: br}, s.TLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		s.Log.Info("redis client TLS handshake failed", "client_address", client, "error", err.Error())
		return
	}
	cr := bufio.NewReader(tc)
	in, ok := s.awaitSignIn(tc, cr)
	if !ok {
		return
	}
	if !strings.Contains(in.user, "#") || !strings.Contains(in.user, "@") {
		_ = writeError(tc, msgUsage)
		return
	}
	g, err := s.CP.Database(ctx, in.token, in.user, client)
	if err != nil {
		switch dbcore.Code(err) {
		case "UNAUTHENTICATED":
			_ = writeError(tc, msgToken)
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			msg := msgDenied
			if dbcore.AssetFrozen(err) {
				msg = "WRONGPASS " + dbcore.MsgAssetFrozen
			}
			_ = writeError(tc, msg)
		default:
			s.Log.Warn("redis connection not decided", "client_address", client, "error", err.Error())
			_ = writeError(tc, msgUnavailable)
		}
		return
	}
	s.session(ctx, tc, cr, g, in, client)
}

// awaitSignIn answers a client until it signs in with AUTH or HELLO's
// AUTH; it reports false when the connection must end.
func (s *Server) awaitSignIn(conn net.Conn, r *bufio.Reader) (signIn, bool) {
	for range authAttempts {
		args, err := readCommand(r, maxAuthCommand)
		if err != nil {
			if errors.Is(err, errProtocol) || errors.Is(err, errTooLarge) {
				_ = writeError(conn, msgProtocol)
			}
			return signIn{}, false
		}
		if len(args) == 0 {
			continue
		}
		reply := msgNoAuth
		switch strings.ToUpper(string(args[0])) {
		case "AUTH":
			if len(args) == 3 {
				return signIn{user: string(args[1]), token: string(args[2])}, true
			}
			reply = msgUsage
		case "HELLO":
			in, msg := parseHello(args)
			if msg == "" {
				return in, true
			}
			reply = msg
		case "QUIT":
			_, _ = io.WriteString(conn, "+OK\r\n")
			return signIn{}, false
		}
		if writeError(conn, reply) != nil {
			return signIn{}, false
		}
	}
	return signIn{}, false
}

// parseHello reads HELLO <proto> [AUTH <user> <pass>] [SETNAME <name>];
// it returns the error to answer when the client cannot sign in with it.
func parseHello(args [][]byte) (signIn, string) {
	in := signIn{hello: true}
	if len(args) < 2 {
		return in, msgHelloNoAuth
	}
	in.proto = args[1]
	if p := string(args[1]); p != "2" && p != "3" {
		return in, msgNoProto
	}
	auth := false
	for i := 2; i < len(args); i++ {
		switch strings.ToUpper(string(args[i])) {
		case "AUTH":
			if i+2 >= len(args) {
				return in, "ERR Syntax error in HELLO option 'auth'"
			}
			in.user, in.token, auth = string(args[i+1]), string(args[i+2]), true
			i += 2
		case "SETNAME":
			if i+1 >= len(args) {
				return in, "ERR Syntax error in HELLO option 'setname'"
			}
			in.name = args[i+1]
			i++
		default:
			return in, "ERR Syntax error in HELLO option '" + string(args[i]) + "'"
		}
	}
	if !auth {
		return in, msgHelloNoAuth
	}
	return in, ""
}

// errServerAuth means the server refused the account's password.
var errServerAuth = errors.New("the database server refused the account's credentials")

// open connects and signs in to the server of g with the account's
// password, the way the client signed in (AUTH, or HELLO with its
// protocol and name). It returns the reply the client gets.
func (s *Server) open(ctx context.Context, g dbcore.Grant, in signIn) (net.Conn, *bufio.Reader, []byte, error) {
	creds, err := s.Upstream.Credentials(ctx, s.Vault, g)
	if err != nil {
		return nil, nil, nil, err
	}
	// A certificate account signs in with its password too: Redis gives
	// a connection its user by AUTH only (ADR-0090).
	password := creds.Password
	if password == "" {
		return nil, nil, nil, errors.New("a Redis certificate account needs a password too: the server knows its user by AUTH")
	}
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	conn := c
	if mode := s.Upstream.Mode; mode == UpstreamRequire || mode == UpstreamVerifyFull {
		cfg, _ := s.Upstream.TLSConfigWith(g.Address, creds)
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = c.Close()
			// Most often a server without TLS: said in the log, where the
			// operator looks, never to the client.
			return nil, nil, nil, fmt.Errorf("TLS to the Redis server failed (BASTION_DB_REDIS_SERVER_TLS=%s; a server without TLS needs off, which sends the password in clear): %w", mode, err)
		}
		conn = tc
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cmd := [][]byte{[]byte("AUTH")}
	if in.hello {
		cmd = [][]byte{[]byte("HELLO"), in.proto, []byte("AUTH")}
	}
	if g.Username != "" || in.hello {
		user := g.Username
		if user == "" {
			user = "default"
		}
		cmd = append(cmd, []byte(user))
	}
	cmd = append(cmd, []byte(password))
	if in.name != nil {
		cmd = append(cmd, []byte("SETNAME"), in.name)
	}
	sr := bufio.NewReader(conn)
	reply, err := func() ([]byte, error) {
		if _, err := conn.Write(encodeCommand(cmd)); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if _, err := copyReply(sr, &buf); err != nil {
			return nil, err
		}
		if buf.Len() > 0 && buf.Bytes()[0] == '-' {
			// The server's message (WRONGPASS, NOAUTH...) names no secret,
			// but the client is only told that the gateway could not sign in.
			return nil, fmt.Errorf("%w: %s", errServerAuth, firstWord(buf.Bytes()[1:]))
		}
		return buf.Bytes(), nil
	}()
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, sr, reply, nil
}

// firstWord is the error code of an error reply's text.
func firstWord(b []byte) string {
	if i := bytes.IndexAny(b, " \r\n"); i >= 0 {
		b = b[:i]
	}
	if len(b) > 32 {
		b = b[:32]
	}
	return string(b)
}

// session opens the server side for an allowed connection and relays it.
func (s *Server) session(ctx context.Context, conn net.Conn, cr *bufio.Reader, g dbcore.Grant, in signIn, client string) {
	log := s.Log.With("connection_id", g.ID, "client_address", client)
	life := s.life()
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	policies, err := dbcore.NewPolicies(g, dbcore.Redis)
	if err != nil {
		log.Warn("redis connection refused: its command policies do not compile", "error", err.Error())
		_ = writeError(conn, msgUnavailable)
		life.End(g, true, "command_policy_invalid")
		return
	}
	server, sr, hello, err := s.open(cctx, g, in)
	if err != nil {
		log.Warn("redis server connection failed", "address", g.Address, "error", err.Error())
		if errors.Is(err, errServerAuth) {
			_ = writeError(conn, msgServerAuth)
		} else {
			_ = writeError(conn, "ERR "+targetguard.MessageFor(err, strings.TrimPrefix(msgUnavailable, "ERR ")))
		}
		life.End(g, true, targetguard.Reason(err, "server_unreachable"))
		return
	}
	defer func() { _ = server.Close() }()
	if _, err := conn.Write(hello); err != nil {
		life.End(g, true, "client_disconnected")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("redis connection not started", "error", err.Error())
		life.End(g, true, "control_plane_refused")
		return
	}
	log.Info("redis session open", "asset", g.AssetName, "account", g.Username)

	done := make(chan string, 4)
	var quit atomic.Bool // the client sent QUIT
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go life.Heartbeat(hctx, g, done)
	rl := &relay{
		client: conn, cr: cr, server: server, sr: sr,
		cw: bufio.NewWriter(conn), sw: bufio.NewWriter(server),
		queue:    make(chan entry, 1024),
		stop:     make(chan struct{}),
		policies: policies,
		record:   func(it dbcore.CommandItem) bool { return life.Record(g, it) },
		quit:     &quit,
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
	if reason == "server_closed" && quit.Load() {
		// The server hung up because the client said goodbye.
		reason = "client_closed"
	}
	_ = conn.Close()
	_ = server.Close()
	rl.close()
	failed := reason != "client_closed" && reason != "server_closed"
	life.End(g, failed, reason)
	log.Info("redis session closed", "reason", reason)
}

// Kinds of entries of the relay's queue, one per command of the client,
// in order: what answers it.
const (
	answerServer = iota // the server's next reply
	answerLocal         // the gateway's error, in place of the server's
	answerDrop          // the server's next reply, kept from the client
	answerStream        // from now on, whatever the server sends
)

type entry struct {
	kind int
	msg  string // answerLocal: the error, starting with its code
}

// relay carries one session. Commands go to the server in the order the
// client sent them, each recorded and checked first; a refused command
// is answered by the gateway, in its turn among the server's replies, so
// that a client that pipelines commands reads each reply in order.
type relay struct {
	client net.Conn
	cr     *bufio.Reader
	server net.Conn
	sr     *bufio.Reader
	cw     *bufio.Writer // to the client, under mu
	mu     sync.Mutex
	sw     *bufio.Writer // to the server, by fromClient only

	queue    chan entry
	stop     chan struct{} // closed when the session ends
	closed   sync.Once
	policies *dbcore.Policies
	record   func(dbcore.CommandItem) bool
	quit     *atomic.Bool

	// Owned by fromClient.
	streaming bool // replies no longer follow commands one for one
	inMulti   bool // between MULTI and EXEC or DISCARD
	dirty     bool // a command of the transaction was refused
}

func (rl *relay) close() {
	rl.closed.Do(func() { close(rl.stop) })
}

// enqueue says what answers the next command. When the queue is full,
// the commands sent but not yet flushed go to the server first: their
// replies are what drains it.
func (rl *relay) enqueue(e entry) error {
	select {
	case rl.queue <- e:
		return nil
	default:
	}
	if err := rl.sw.Flush(); err != nil {
		return err
	}
	select {
	case rl.queue <- e:
		return nil
	case <-rl.stop:
		return net.ErrClosed
	}
}

// refuse answers a command with the gateway's error, in its turn.
func (rl *relay) refuse(msg string) error {
	if rl.inMulti {
		rl.dirty = true
	}
	if rl.streaming {
		// The server's replies no longer follow commands: the error goes
		// to the client at once, between two whole replies.
		rl.mu.Lock()
		defer rl.mu.Unlock()
		if err := writeError(rl.cw, msg); err != nil {
			return err
		}
		return rl.cw.Flush()
	}
	return rl.enqueue(entry{kind: answerLocal, msg: msg})
}

// gatewayRefusal is the error of a command the gateway never relays:
// another sign-in; RESET, which signs the connection in again as the
// server's default user when that user needs no password; replication;
// and CLIENT REPLY, which would leave the server's replies out of step
// with the commands.
func gatewayRefusal(name, sub string, args [][]byte) string {
	switch name {
	case "AUTH":
		return msgChangeUser
	case "RESET":
		return msgReset
	case "HELLO":
		for _, a := range args[min(len(args), 2):] {
			if strings.EqualFold(string(a), "AUTH") {
				return msgChangeUser
			}
		}
	case "SYNC", "PSYNC", "REPLCONF", "REPLICAOF", "SLAVEOF":
		return msgReplication
	case "CLIENT":
		if sub == "REPLY" {
			return msgClientReply
		}
	}
	return ""
}

// streams are the commands after which a server sends what no command
// asked for: messages of subscribed channels, MONITOR's feed.
var streams = map[string]bool{"SUBSCRIBE": true, "PSUBSCRIBE": true, "SSUBSCRIBE": true, "MONITOR": true}

// fromClient reads the client's commands, records and checks each one,
// then sends it to the server or answers it with a refusal. It returns
// why it stopped.
func (rl *relay) fromClient() string {
	for {
		// Commands sent but not flushed go to the server before the
		// gateway waits for more from the client, whether the last one
		// read was relayed or refused.
		if rl.cr.Buffered() == 0 {
			if err := rl.sw.Flush(); err != nil {
				return "server_closed"
			}
		}
		args, err := readCommand(rl.cr, maxCommand)
		if err != nil {
			switch {
			case errors.Is(err, errTooLarge):
				_ = rl.refuse(msgTooLarge)
				_ = rl.sw.Flush()
				return "command_too_large"
			case errors.Is(err, errProtocol):
				_ = rl.refuse(msgProtocol)
				_ = rl.sw.Flush()
				return "protocol_violation"
			}
			return "client_closed"
		}
		if len(args) == 0 {
			continue
		}
		name := strings.ToUpper(string(args[0]))
		sub := ""
		if len(args) > 1 {
			sub = strings.ToUpper(string(args[1]))
		}
		if msg := gatewayRefusal(name, sub, args); msg != "" {
			if rl.refuse(msg) != nil {
				return "client_closed"
			}
			continue
		}
		// Recorded before the server sees it: a command that cannot be
		// recorded is refused (ADR-0049).
		item := commandRecord(args)
		v := rl.policies.Verdict(render(args, nil), &item)
		msg := ""
		switch {
		case !rl.record(item):
			msg = "ERR " + dbcore.NotRecorded
		case cmdpolicy.Refuses(v.Action()):
			msg = "NOPERM " + dbcore.Refusal(v.Rule.Name)
		}
		if msg != "" {
			if rl.refuse(msg) != nil {
				return "client_closed"
			}
			continue
		}
		out := encodeCommand(args)
		answer := answerServer
		switch {
		case name == "EXEC" && rl.dirty:
			// A command of the transaction was refused: the server has
			// queued the others, which must not run without it.
			out, answer = encodeCommand([][]byte{[]byte("DISCARD")}), answerDrop
		case streams[name]:
			answer = answerStream
		}
		switch name {
		case "MULTI":
			rl.inMulti = true
		case "EXEC", "DISCARD":
			rl.inMulti, rl.dirty = false, false
		case "QUIT":
			rl.quit.Store(true)
		}
		if !rl.streaming {
			if err := rl.enqueue(entry{kind: answer}); err != nil {
				return "server_closed"
			}
			if answer == answerDrop {
				if err := rl.enqueue(entry{kind: answerLocal, msg: msgExecAbort}); err != nil {
					return "server_closed"
				}
			}
		}
		if answer == answerStream {
			rl.streaming = true
		}
		if _, err := rl.sw.Write(out); err != nil {
			return "server_closed"
		}
	}
}

// commandRecord is the record of a command: rendered with its secrets
// as ***, clipped.
func commandRecord(args [][]byte) dbcore.CommandItem {
	item := dbcore.Statement("", dbcore.Redis)
	item.Source = "redis"
	secret := secrets(args)
	item.Command, item.Truncated = dbcore.Clip(render(args, secret))
	item.Redacted = len(secret) > 0
	return item
}

// toClient answers the client's commands in order, from the queue: the
// server's replies, which it copies whole and unchanged, and the
// gateway's refusals. RESP3 pushes, which answer no command, go to the
// client as they come. It returns why it stopped, including when the
// server hangs up while no command waits for it.
func (rl *relay) toClient() string {
	ready := make(chan error)
	resume := make(chan struct{})
	go rl.watchServer(ready, resume)
	// seen holds what watchServer said when toClient took it before the
	// entry it belongs to.
	var seen *error
	next := func() (error, bool) {
		if seen != nil {
			err := *seen
			seen = nil
			return err, true
		}
		select {
		case err := <-ready:
			return err, true
		case <-rl.stop:
			return nil, false
		}
	}
	for {
		var e entry
		select {
		case e = <-rl.queue:
		case err := <-ready:
			// An entry is queued before its command goes to the server:
			// when the server spoke, the entry it answers is already there.
			select {
			case e = <-rl.queue:
				seen = &err
			default:
				// The server spoke, or hung up, with no command waiting.
				if reason := rl.serverReply(err, false, resume, true); reason != "" {
					return reason
				}
				continue
			}
		case <-rl.stop:
			return "client_closed"
		}
		switch e.kind {
		case answerLocal:
			if rl.writeLocal(e.msg) != nil {
				return "client_closed"
			}
		case answerServer, answerDrop:
			for {
				err, ok := next()
				if !ok {
					return "client_closed"
				}
				reason := rl.serverReply(err, e.kind == answerDrop, resume, false)
				if reason == errPushed {
					continue
				}
				if reason != "" {
					return reason
				}
				break
			}
		case answerStream:
			for {
				err, ok := next()
				if !ok {
					return "client_closed"
				}
				if reason := rl.serverReply(err, false, resume, false); reason != "" && reason != errPushed {
					return reason
				}
			}
		}
	}
}

// watchServer tells toClient each time the server has something to read
// (nil) or has hung up (an error), and waits for toClient to read it
// before it looks again.
func (rl *relay) watchServer(ready chan<- error, resume <-chan struct{}) {
	for {
		_, err := rl.sr.Peek(1)
		select {
		case ready <- err:
		case <-rl.stop:
			return
		}
		if err != nil {
			return
		}
		select {
		case <-resume:
		case <-rl.stop:
			return
		}
	}
}

func (rl *relay) writeLocal(msg string) error {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if err := writeError(rl.cw, msg); err != nil {
		return err
	}
	return rl.cw.Flush()
}

// errPushed is serverReply's answer when it copied a RESP3 push, which
// answers no command.
const errPushed = "pushed"

// serverReply copies the server's next reply to the client, or reads it
// for nothing when drop is set (a push always goes to the client). err is
// what watchServer said. unasked is set when no command waits for a
// reply: only a push may come then.
func (rl *relay) serverReply(err error, drop bool, resume chan<- struct{}, unasked bool) string {
	if err != nil {
		return "server_closed"
	}
	reason := func() string {
		rl.mu.Lock()
		defer rl.mu.Unlock()
		b, _ := rl.sr.Peek(1)
		if unasked && b[0] != '>' {
			return "protocol_violation"
		}
		var w io.Writer = rl.cw
		if drop && b[0] != '>' {
			w = io.Discard
		}
		push, err := copyReply(rl.sr, w)
		if err != nil {
			if errors.Is(err, errProtocol) {
				return "protocol_violation"
			}
			return "server_closed"
		}
		if rl.sr.Buffered() == 0 {
			if err := rl.cw.Flush(); err != nil {
				return "client_closed"
			}
		}
		if push {
			return errPushed
		}
		return ""
	}()
	if reason == "" || reason == errPushed {
		select {
		case resume <- struct{}{}:
		case <-rl.stop:
			return "client_closed"
		}
	}
	if unasked && reason == errPushed {
		return ""
	}
	return reason
}
