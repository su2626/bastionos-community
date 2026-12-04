// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// session is the workbench's client connection into a protocol server.
type session interface {
	// run runs sql and returns its results within lim.
	run(ctx context.Context, sql string, lim Limits, mask *masker) (results []Result, omitted int, err error)
	// usable reports whether the connection still works after an error.
	usable() bool
	// closed is closed when the protocol server closed the connection.
	closed() <-chan struct{}
	close() error
	// protocol is the session's protocol.
	protocol() string
	// grant is the connection's grant, nil when unknown.
	grant() *dbcore.Grant
	// stream runs one statement and hands its columns, then each row,
	// without limits: each value nil (NULL), a string, or []byte
	// (binary). An exporting session (ADR-0093).
	stream(ctx context.Context, query string, header func([]column) error, row func([]any) error) error
}

// pipeTLS is the client's TLS inside the process: the protocol servers
// require TLS of every client, and this connection never leaves memory,
// so there is nothing to verify the server's certificate against.
func pipeTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- in-memory pipe to the gateway's own server
}

// dialer dials pipe and keeps the end of the first connection, the
// session's; later ones (PostgreSQL's cancel requests) are not watched.
type dialer struct {
	pipe *Pipe
	mu   sync.Mutex
	end  *serverEnd
}

func (d *dialer) dial(ctx context.Context) (net.Conn, error) {
	c, end, err := d.pipe.dial(ctx)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.end == nil {
		d.end = end
	}
	d.mu.Unlock()
	return c, nil
}

func (d *dialer) closed() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.end == nil {
		return nil
	}
	return d.end.closed
}

// grant is the session's grant, nil before the gateway gave one.
func (d *dialer) grant() *dbcore.Grant {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.end == nil {
		return nil
	}
	return d.end.grant.Load()
}

// mysqlNet is the network the MySQL driver dials the pipe on; the
// session's dialer comes with the context.
const mysqlNet = "bastion-workbench"

type dialerKey struct{}

func init() {
	mysql.RegisterDialContext(mysqlNet, func(ctx context.Context, _ string) (net.Conn, error) {
		d, ok := ctx.Value(dialerKey{}).(*dialer)
		if !ok {
			return nil, errors.New("workbench: no session to dial for")
		}
		return d.dial(ctx)
	})
}

// dialing gives its dialer to the MySQL driver's connections.
type dialing struct {
	driver.Connector
	d *dialer
}

func (c dialing) Connect(ctx context.Context) (driver.Conn, error) {
	return c.Connector.Connect(context.WithValue(ctx, dialerKey{}, c.d))
}

// pipeDialer is the SQL Server driver's dialer; a host dialer, so that
// the driver resolves no name.
type pipeDialer struct{ d *dialer }

func (pipeDialer) HostName() string { return "workbench" }

func (p pipeDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return p.d.dial(ctx)
}

// connect opens the session of open.
func connect(ctx context.Context, pipe *Pipe, open message) (session, error) {
	d := &dialer{pipe: pipe}
	switch open.Protocol {
	case PostgreSQL:
		return connectPostgreSQL(ctx, d, open)
	case MySQL, SQLServer:
		return connectSQL(ctx, d, open)
	}
	return nil, fmt.Errorf("protocol %q", open.Protocol)
}

// pgSession is a PostgreSQL session: the simple query protocol runs a
// script as the server would from psql, statement by statement, and
// answers each statement's tag.
type pgSession struct {
	d    *dialer
	conn *pgconn.PgConn
}

func connectPostgreSQL(ctx context.Context, d *dialer, open message) (session, error) {
	cfg, err := pgconn.ParseConfig("host=workbench port=5432 sslmode=require")
	if err != nil {
		return nil, err
	}
	cfg.User, cfg.Password, cfg.Database = open.User, open.Ticket, open.Database
	cfg.TLSConfig = pipeTLS()
	cfg.Fallbacks = nil
	cfg.RuntimeParams = map[string]string{"application_name": "BastionOS SQL workbench"}
	cfg.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"workbench"}, nil }
	cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.dial(ctx) }
	// A cancelled query is cancelled at the server, as psql does; the
	// session goes on. Only a server that does not answer the cancel
	// loses the connection.
	cfg.BuildContextWatcherHandler = func(c *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.CancelRequestContextWatcherHandler{Conn: c, DeadlineDelay: 15 * time.Second}
	}
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &pgSession{d: d, conn: conn}, nil
}

func (s *pgSession) run(ctx context.Context, sql string, lim Limits, mask *masker) ([]Result, int, error) {
	c := &collector{lim: lim, mask: mask, query: sql}
	mr := s.conn.Exec(ctx, sql)
	for mr.NextResult() {
		rr := mr.ResultReader()
		fields := rr.FieldDescriptions()
		var r *Result
		if len(fields) > 0 {
			columns := make([]string, len(fields))
			for i, f := range fields {
				columns[i] = f.Name
			}
			r = c.begin(columns)
		} else {
			r = c.begin([]string{})
		}
		for rr.NextRow() {
			if c.full(r) {
				c.skip(r)
				continue
			}
			raw := rr.Values()
			values := make([]*string, len(raw))
			for i, v := range raw {
				if v != nil {
					t := text(v)
					values[i] = &t
				}
			}
			c.add(r, values)
		}
		tag, err := rr.Close()
		if err != nil {
			_ = mr.Close()
			return nil, 0, err
		}
		r.Tag = tag.String()
	}
	if err := mr.Close(); err != nil {
		return nil, 0, err
	}
	return c.results, c.omitted, nil
}

func (s *pgSession) usable() bool            { return !s.conn.IsClosed() }
func (s *pgSession) closed() <-chan struct{} { return s.d.closed() }
func (s *pgSession) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.conn.Close(ctx)
}

// sqlSession is a MySQL, MariaDB or SQL Server session through
// database/sql, on one connection held for the session.
type sqlSession struct {
	d    *dialer
	db   *sql.DB
	conn *sql.Conn
	lost bool
	// closesOnCancel: the MySQL driver cancels a query by closing its
	// connection, which ends the session.
	closesOnCancel bool
	proto          string
}

func connectSQL(ctx context.Context, d *dialer, open message) (session, error) {
	var db *sql.DB
	switch open.Protocol {
	case MySQL:
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.DBName = open.User, open.Ticket, open.Database
		cfg.Net, cfg.Addr = mysqlNet, "workbench:3306"
		cfg.TLS = pipeTLS()
		cfg.ParseTime = false
		cfg.InterpolateParams = false
		// A script runs as one query, its statements answering in turn, as
		// the gateway offers any MySQL client.
		cfg.MultiStatements = true
		cfg.Timeout = connectTimout
		// The gateway asks for the password over TLS only; inside the pipe.
		cfg.AllowCleartextPasswords = true
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, err
		}
		db = sql.OpenDB(dialing{Connector: c, d: d})
	case SQLServer:
		cfg := msdsn.Config{
			Host: "workbench", Port: 1433, User: open.User, Password: open.Ticket, Database: open.Database,
			Encryption: msdsn.EncryptionRequired, TLSConfig: pipeTLS(), DialTimeout: connectTimout,
			AppName: "BastionOS SQL workbench", Protocols: []string{"tcp"},
			Parameters: map[string]string{},
		}
		c := mssql.NewConnectorConfig(cfg)
		c.Dialer = pipeDialer{d}
		db = sql.OpenDB(c)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	conn, err := db.Conn(ctx)
	if err == nil {
		err = conn.PingContext(ctx)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &sqlSession{d: d, db: db, conn: conn, closesOnCancel: open.Protocol == MySQL, proto: open.Protocol}, nil
}

func (s *sqlSession) run(ctx context.Context, query string, lim Limits, mask *masker) ([]Result, int, error) {
	c := &collector{lim: lim, mask: mask, query: query}
	rows, err := s.conn.QueryContext(ctx, query)
	if err != nil {
		s.check(err)
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for {
		columns, err := rows.Columns()
		if err != nil {
			s.check(err)
			return nil, 0, err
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
				s.check(err)
				return nil, 0, err
			}
			values := make([]*string, len(raw))
			for i, v := range raw {
				values[i] = show(v)
			}
			c.add(r, values)
		}
		if err := rows.Err(); err != nil {
			s.check(err)
			return nil, 0, err
		}
		if len(columns) == 0 {
			r.Tag = "OK"
		}
		if !rows.NextResultSet() {
			break
		}
	}
	if err := rows.Err(); err != nil {
		s.check(err)
		return nil, 0, err
	}
	return c.results, c.omitted, nil
}

// check notes a connection the driver gave up.
func (s *sqlSession) check(err error) {
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || (s.closesOnCancel && errors.Is(err, context.Canceled)) {
		s.lost = true
	}
}

func (s *sqlSession) usable() bool {
	if s.lost {
		return false
	}
	select {
	case <-s.d.closed():
		return false
	default:
		return true
	}
}

func (s *sqlSession) closed() <-chan struct{} { return s.d.closed() }

func (s *sqlSession) close() error {
	_ = s.conn.Close()
	return s.db.Close()
}

// show is a value of database/sql shown as text.
func show(v any) *string {
	var t string
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		t = text(x)
	case string:
		t = x
	case time.Time:
		t = x.Format("2006-01-02 15:04:05.999999999 -07:00")
	case int64:
		t = strconv.FormatInt(x, 10)
	case float64:
		t = strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		t = strconv.FormatBool(x)
	default:
		t = fmt.Sprint(x)
	}
	return &t
}

// serverMessage is what the database, or the gateway speaking as one,
// said of err; "" when it said nothing.
func serverMessage(err error) string {
	if m := gatewayMessage(err); m != "" {
		return m
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Message
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Message
	}
	var se mssql.Error
	if errors.As(err, &se) {
		return se.Message
	}
	return ""
}

// refusal is what the browser is told of a session that did not open:
// the gateway's own message to clients (an expired ticket, access
// refused, the server unreachable…).
func refusal(err error) string {
	if m := serverMessage(err); m != "" {
		return m
	}
	return "The workbench could not open the database. Open it again."
}

// queryError is what the browser is told of a query that failed.
func queryError(err error) string {
	if m := serverMessage(err); m != "" {
		return m
	}
	if errors.Is(err, context.Canceled) {
		return "The query was cancelled."
	}
	return "The query failed: " + err.Error()
}

// maskedFailure is what the browser is told of a statement that failed
// while a masking policy applies.
const maskedFailure = "The statement failed, or a policy refused it. The server's message is hidden because a masking policy applies to this account: an error message can quote the values it masks."

// maskedQueryError is what the browser is told of a query that failed
// in a session mk masks (ADR-0108). What the server says of an error is
// not a result the gateway can mask, and it can quote a masked value in
// clear (CAST(card_number AS int): invalid input syntax for type
// integer: "4111…"), whether or not the statement names the column, so
// none of it is relayed: the gateway's own messages and the server's
// error code are all the browser gets. A nil mk hides nothing.
func maskedQueryError(err error, mk *masker) string {
	if mk == nil {
		return queryError(err)
	}
	var ge *gatewayError
	if errors.As(err, &ge) {
		return ge.msg
	}
	if errors.Is(err, context.Canceled) {
		return "The query was cancelled."
	}
	if c := errorCode(err); c != "" {
		return maskedFailure + " (" + c + ")"
	}
	return maskedFailure
}

// errorCode is the code the server gave err, which carries no data:
// "SQLSTATE 22P02", "error 1292"; "" when it gave none.
func errorCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if sqlstate(pe.Code) {
			return "SQLSTATE " + pe.Code
		}
		return ""
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return "error " + strconv.Itoa(int(me.Number))
	}
	var se mssql.Error
	if errors.As(err, &se) {
		return "error " + strconv.Itoa(int(se.Number))
	}
	return ""
}

// sqlstate reports whether c has the form of an SQLSTATE: five digits
// or capital letters. A server-side RAISE chooses its own code, so one
// of another form is not relayed.
func sqlstate(c string) bool {
	if len(c) != 5 {
		return false
	}
	for i := 0; i < len(c); i++ {
		if b := c[i]; (b < '0' || b > '9') && (b < 'A' || b > 'Z') {
			return false
		}
	}
	return true
}
