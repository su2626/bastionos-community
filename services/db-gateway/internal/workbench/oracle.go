// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// OracleServer opens the workbench's Oracle Database sessions (ADR-0088).
// The workbench opens Oracle itself, and does what a protocol server
// does: it redeems the ticket with the control plane, signs in to the
// server as the account with the Enterprise build's driver (ADR-0111),
// checks each statement against the command policies and records it
// before the server sees it, reports the session's heartbeats, and ends
// it on expiry or termination.
type OracleServer struct {
	// Driver is the Enterprise build's Oracle Database client.
	Driver OracleDriver
	CP     dbcore.ControlPlane
	Vault  dbcore.Unwrapper
	Log    *slog.Logger
	// Upstream is how the link to servers is protected: prefer asks for
	// Oracle's native network encryption, require insists on it, and
	// verify-full speaks TLS (TCPS) on the asset's port and verifies the
	// server's certificate.
	Upstream dbcore.Upstream
	// HeartbeatInterval and ControlPlaneLossLimit are those of the other
	// protocols' sessions.
	HeartbeatInterval     time.Duration
	ControlPlaneLossLimit time.Duration
	// Dial connects to a server (net.Dialer by default; tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// RecordDelays shortens the retries of statement records in tests.
	RecordDelays []time.Duration
}

// OracleDriver is the Oracle Database client of the Enterprise build
// (ADR-0111): the workbench's Oracle sessions run on it, and without one
// the workbench does not offer Oracle.
type OracleDriver interface {
	// Connector signs in to the server of g, service service, as the
	// account with password, dialling with dial, the link protected as
	// upstream says.
	Connector(g dbcore.Grant, service, password string, upstream dbcore.Upstream,
		dial func(ctx context.Context, network, addr string) (net.Conn, error)) (driver.Connector, error)
	// MaxPassword is the longest password the driver signs in with.
	MaxPassword() int
	// ServerMessage is what the server said of err, "" when err is not
	// the server's.
	ServerMessage(err error) string
	// Statements cuts a script into the statements Oracle runs one by one.
	Statements(text string) []string
}

// Messages of the Oracle workbench.
const (
	oraMsgService     = "Give the service name of the database (for example FREEPDB1)."
	oraMsgToken       = "The workbench's ticket is no longer valid. Open the database again."
	oraMsgDenied      = "Access denied by BastionOS."
	oraMsgUnavailable = "BastionOS cannot reach the database now. Try again later."
	oraMsgServerAuth  = "BastionOS could not sign in to the database with this account."
	oraMsgTooLong     = "BastionOS signs in to Oracle with passwords of at most 30 bytes; this account's is longer. Give the account a shorter password."
)

// gatewayError is the gateway's own message, shown as the database's.
type gatewayError struct{ msg string }

func (e *gatewayError) Error() string { return e.msg }

// serverError is what the server said of err, as the driver read it.
type serverError struct {
	msg string
	err error
}

func (e *serverError) Error() string { return e.msg }
func (e *serverError) Unwrap() error { return e.err }

// said is err with what the server said of it, when it said something.
func (o *OracleServer) said(err error) error {
	if m := o.Driver.ServerMessage(err); m != "" {
		return &serverError{msg: m, err: err}
	}
	return err
}

func (o *OracleServer) dial(ctx context.Context, nw, addr string) (net.Conn, error) {
	if o.Dial != nil {
		return o.Dial(ctx, nw, addr)
	}
	return targetguard.DialContext(ctx, nw, addr)
}

func (o *OracleServer) life() *dbcore.Life {
	return &dbcore.Life{CP: o.CP, Log: o.Log, Protocol: "oracle", HeartbeatInterval: o.HeartbeatInterval,
		ControlPlaneLossLimit: o.ControlPlaneLossLimit, RecordDelays: o.RecordDelays}
}

// open redeems the ticket of a workbench's open message and signs in
// within cctx; the session lasts until ctx ends, or its grant expires.
func (o *OracleServer) open(ctx, cctx context.Context, open message) (session, error) {
	service := strings.TrimSpace(open.Database)
	if service == "" || strings.ContainsAny(service, "()=/\\ \t\r\n'\"") {
		return nil, &gatewayError{oraMsgService}
	}
	g, err := o.CP.Database(cctx, open.Ticket, open.User, "127.0.0.1")
	if err != nil {
		switch dbcore.Code(err) {
		case "UNAUTHENTICATED":
			return nil, &gatewayError{oraMsgToken}
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			return nil, &gatewayError{dbcore.Denied(err, oraMsgDenied)}
		}
		o.Log.Warn("oracle workbench session not decided", "error", err.Error())
		return nil, &gatewayError{oraMsgUnavailable}
	}
	log := o.Log.With("connection_id", g.ID)
	life := o.life()
	policies, err := dbcore.NewPolicies(g, dbcore.Oracle)
	if err != nil {
		log.Warn("oracle workbench session refused: its command policies do not compile", "error", err.Error())
		life.End(g, true, "command_policy_invalid")
		return nil, &gatewayError{oraMsgUnavailable}
	}
	password, err := dbcore.Password(cctx, o.Vault, g)
	if err != nil {
		log.Warn("oracle workbench credential unavailable", "error", err.Error())
		life.End(g, true, "server_unreachable")
		return nil, &gatewayError{oraMsgUnavailable}
	}
	if len(password) > o.Driver.MaxPassword() {
		log.Warn("oracle workbench session refused: the account's password is longer than the driver signs in with", "length", len(password))
		life.End(g, true, "credential_unsupported")
		return nil, &gatewayError{oraMsgTooLong}
	}
	connector, err := o.Driver.Connector(g, service, password, o.Upstream, o.dial)
	if err != nil {
		log.Warn("oracle workbench session refused: no connector", "error", err.Error())
		life.End(g, true, "server_unreachable")
		return nil, &gatewayError{oraMsgUnavailable}
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	sctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	octx, ocancel := context.WithDeadline(cctx, g.ExpiresAt)
	defer ocancel()
	conn, err := db.Conn(octx)
	if err == nil {
		err = conn.PingContext(octx)
	}
	if err != nil {
		cancel()
		_ = db.Close()
		log.Warn("oracle server connection failed", "address", g.Address, "error", err.Error())
		life.End(g, true, targetguard.Reason(err, "server_unreachable"))
		if m := o.Driver.ServerMessage(err); m != "" {
			// The server's own reason, such as a service it does not
			// know: the client asked for it, as the account.
			return nil, &gatewayError{oraMsgServerAuth + " The database server says: " + m}
		}
		return nil, &gatewayError{targetguard.MessageFor(err, oraMsgUnavailable)}
	}
	if err := o.CP.Start(octx, g); err != nil {
		cancel()
		_ = conn.Close()
		_ = db.Close()
		log.Warn("oracle workbench session not started", "error", err.Error())
		life.End(g, true, "control_plane_refused")
		return nil, &gatewayError{oraMsgUnavailable}
	}
	log.Info("oracle workbench session open", "asset", g.AssetName, "account", g.Username, "service", service)
	s := &oraSession{o: o, g: g, life: life, policies: policies, db: db, conn: conn, log: log,
		ctx: sctx, cancel: cancel, ended: make(chan struct{})}
	done := make(chan string, 1)
	go life.Heartbeat(sctx, g, done)
	go func() {
		reason := ""
		select {
		case reason = <-done:
		case <-sctx.Done():
			reason = dbcore.ReasonExpired
			if ctx.Err() != nil {
				reason = "gateway_stopped"
			}
		case <-s.ended:
			return
		}
		s.end(true, reason)
	}()
	return s, nil
}

// oraSession is an Oracle session of the workbench.
type oraSession struct {
	o        *OracleServer
	g        dbcore.Grant
	life     *dbcore.Life
	policies *dbcore.Policies
	db       *sql.DB
	conn     *sql.Conn
	log      *slog.Logger
	// ctx ends with the session: on expiry, termination or close.
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	ended  chan struct{}
	lost   bool
}

// end closes the session once, and reports why.
func (s *oraSession) end(failed bool, reason string) {
	s.once.Do(func() {
		s.cancel()
		_ = s.conn.Close()
		_ = s.db.Close()
		close(s.ended)
		s.life.End(s.g, failed, reason)
		s.log.Info("oracle workbench session closed", "reason", reason)
	})
}

func (s *oraSession) closed() <-chan struct{} { return s.ended }

func (s *oraSession) usable() bool {
	select {
	case <-s.ended:
		return false
	default:
		return !s.lost
	}
}

func (s *oraSession) close() error {
	s.end(false, "client_closed")
	return nil
}

// run runs each statement of text in turn: checked, recorded, then sent.
// It stops at the first that fails; the results of those before it are
// lost with the error, as a script's are in the other protocols.
func (s *oraSession) run(ctx context.Context, text string, lim Limits, mask *masker) ([]Result, int, error) {
	// The statements end with the session: end cancels s.ctx before it
	// closes the connection, whose Close waits for them.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-s.ctx.Done():
			stop()
		case <-ctx.Done():
		}
	}()
	// The whole text is checked first: a refused statement stops the
	// text before any of it runs, and only it is recorded (ADR-0049).
	sts := s.o.Driver.Statements(text)
	items := make([]dbcore.CommandItem, len(sts))
	for i, st := range sts {
		item, v := s.policies.Check(st)
		if v != nil && cmdpolicy.Refuses(v.Action()) {
			if !s.life.Record(s.g, item) {
				return nil, 0, &gatewayError{dbcore.NotRecorded}
			}
			return nil, 0, &gatewayError{dbcore.Refusal(v.Rule.Name)}
		}
		items[i] = item
	}
	c := &collector{lim: lim, mask: mask, query: text}
	for i, st := range sts {
		if !s.life.Record(s.g, items[i]) {
			return nil, 0, &gatewayError{dbcore.NotRecorded}
		}
		if err := s.statement(ctx, c, st); err != nil {
			if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) {
				s.lost = true
			}
			return nil, 0, s.o.said(err)
		}
	}
	return c.results, c.omitted, nil
}

// statement runs one statement: a query's rows, or what it did.
func (s *oraSession) statement(ctx context.Context, c *collector, st string) error {
	if !returnsRows(st) {
		res, err := s.conn.ExecContext(ctx, st)
		if err != nil {
			return err
		}
		r := c.begin([]string{})
		r.Tag = "OK"
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			r.Tag = strconv.FormatInt(n, 10) + " rows"
		}
		return nil
	}
	rows, err := s.conn.QueryContext(ctx, st)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	r := c.begin(append([]string{}, columns...))
	for rows.Next() {
		if c.full(r) {
			c.skip(r)
			continue
		}
		raw := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		values := make([]*string, len(raw))
		for i, v := range raw {
			values[i] = show(v)
		}
		c.add(r, values)
	}
	return rows.Err()
}

// returnsRows reports whether statement st is a query.
func returnsRows(st string) bool {
	w := strings.ToUpper(firstWord(st))
	return w == "SELECT" || w == "WITH"
}

// firstWord is the first word of st, comments and parentheses skipped.
func firstWord(st string) string {
	s := st
	for {
		s = strings.TrimLeft(s, " \t\r\n(")
		switch {
		case strings.HasPrefix(s, "--"):
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = s[i+1:]
				continue
			}
			return ""
		case strings.HasPrefix(s, "/*"):
			if i := strings.Index(s[2:], "*/"); i >= 0 {
				s = s[i+4:]
				continue
			}
			return ""
		}
		end := 0
		for end < len(s) && identChar(s[end]) {
			end++
		}
		return s[:end]
	}
}

// gatewayMessage is the gateway's own message in err, or what the Oracle
// server said of it; "" otherwise.
func gatewayMessage(err error) string {
	var ge *gatewayError
	if errors.As(err, &ge) {
		return ge.msg
	}
	var se *serverError
	if errors.As(err, &se) {
		return se.msg
	}
	return ""
}

// identChar reports whether c can be part of an unquoted Oracle name.
func identChar(c byte) bool {
	return c == '_' || c == '$' || c == '#' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
