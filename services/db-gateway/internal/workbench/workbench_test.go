// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	_ "github.com/microsoft/go-mssqldb"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/mysql"
	"github.com/su2626/bastionos/services/db-gateway/internal/pg"
)

func TestClip(t *testing.T) {
	c := &collector{lim: Limits{Rows: 2, Cell: 4, Bytes: 1000, Results: 10}}
	r := c.begin([]string{"a"})
	v := func(s string) []*string { return []*string{&s} }
	c.add(r, v("abcdef"))
	c.add(r, v("éé"))
	c.add(r, v("x"))
	c.add(r, []*string{nil})
	if r.RowCount != 4 || !r.Truncated || !r.Clipped || len(r.Rows) != 2 || *r.Rows[0][0] != "abcd…" || *r.Rows[1][0] != "éé" {
		t.Fatalf("result: %+v", r)
	}
	// é is two bytes: a cut never splits a character.
	if got := clip("aéé", 4); got != "aé…" {
		t.Fatalf("clip %q", got)
	}
	if text([]byte{0xff, 0x01}) != `\xff01` || text([]byte("ok")) != "ok" {
		t.Fatal("text")
	}
	// The bytes of one answer bound its rows across results.
	c = &collector{lim: Limits{Rows: 10, Cell: 100, Bytes: resultRoom + valueRoom + 1 + rowRoom + valueRoom + 10, Results: 10}}
	r = c.begin([]string{"a"})
	c.add(r, v("0123456789"))
	c.add(r, v("e"))
	if len(r.Rows) != 1 || !r.Truncated || r.RowCount != 2 {
		t.Fatalf("bytes limit: %+v", r)
	}
	if r = c.begin([]string{"b"}); r.Truncated != true || len(c.results) != 1 || c.omitted != 1 {
		t.Fatalf("a result past the bytes: %+v %d", r, c.omitted)
	}
}

// TestManyEmptyResults: results of NULLs and empty values are bounded too,
// in their number and in the room of their rows.
func TestManyEmptyResults(t *testing.T) {
	c := &collector{lim: Limits{Rows: 1000, Cell: 4096, Bytes: 1 << 20, Results: 100}}
	for range 10_000 {
		r := c.begin([]string{"n"})
		for range 1000 {
			c.add(r, []*string{nil})
		}
	}
	rows := 0
	for _, r := range c.results {
		rows += len(r.Rows)
	}
	if len(c.results) > 100 || c.omitted < 9_900 || rows*(rowRoom+valueRoom) > 1<<20 {
		t.Fatalf("%d results, %d omitted, %d rows kept", len(c.results), c.omitted, rows)
	}
}

// fakeCP is the control plane: one ticket, for one user name, once.
type fakeCP struct {
	mu         sync.Mutex
	user       string
	grant      dbcore.Grant
	used       bool
	terminate  bool
	ended      map[string]string
	statements []string
	items      []dbcore.CommandItem
	transfers  []dbcore.TransferItem
}

func (c *fakeCP) Transfers(_ context.Context, _ dbcore.Grant, items []dbcore.TransferItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.transfers = append(c.transfers, items...)
	return nil
}

func (c *fakeCP) Database(_ context.Context, token, user, _ string) (dbcore.Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if token != "ticket" || user != c.user || c.used {
		return dbcore.Grant{}, &dbcore.APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	c.used = true
	g := c.grant
	g.ID = "conn-1"
	return g, nil
}

func (c *fakeCP) Start(context.Context, dbcore.Grant) error { return nil }

func (c *fakeCP) End(_ context.Context, g dbcore.Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended[g.ID] = reason
	return nil
}

func (c *fakeCP) Heartbeat(context.Context, dbcore.Grant) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminate, nil
}

func (c *fakeCP) Commands(_ context.Context, _ dbcore.Grant, items []dbcore.CommandItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, it := range items {
		c.statements = append(c.statements, it.Command)
	}
	c.items = append(c.items, items...)
	return nil
}

func (c *fakeCP) snapshot() (map[string]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ended := map[string]string{}
	for k, v := range c.ended {
		ended[k] = v
	}
	return ended, append([]string(nil), c.statements...)
}

type fakeVault struct{ password string }

func (v fakeVault) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	return map[string]string{"password": v.password}, nil
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

// browser is the console's end of a workbench.
type browser struct {
	t  *testing.T
	ws *websocket.Conn
}

func (b *browser) send(m message) {
	b.t.Helper()
	data, _ := json.Marshal(m)
	if err := b.ws.Write(context.Background(), websocket.MessageText, data); err != nil {
		b.t.Fatal(err)
	}
}

func (b *browser) read() message {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, data, err := b.ws.Read(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		b.t.Fatal(err)
	}
	return m
}

func (b *browser) query(id int64, sql string) message {
	b.t.Helper()
	b.send(message{Type: "query", ID: id, SQL: sql})
	m := b.read()
	if m.ID != id && m.Type != "closed" {
		b.t.Fatalf("answer to %d: %+v", id, m)
	}
	return m
}

// harness is a workbench in front of one protocol server.
type harness struct {
	t    *testing.T
	cp   *fakeCP
	url  string
	db   string
	user string
	prot string
	wb   *Server
}

// noDrops is the command policy of the tests.
var noDrops = []cmdpolicy.Rule{{ID: "p1", Name: "no drops", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny,
	Match: cmdpolicy.MatchRegex, Patterns: []string{`^\s*drop\s+table\b`}, IgnoreCase: true}}

func newHarness(t *testing.T, protocol, user, db string, cp *fakeCP, serve func(context.Context, net.Listener) error) *harness {
	t.Helper()
	ctx := t.Context()
	cp.user = user
	if cp.ended == nil {
		cp.ended = map[string]string{}
	}
	pipe := NewPipe()
	sctx, stop := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- serve(sctx, pipe) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	wb := &Server{Pipes: map[string]*Pipe{protocol: pipe}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Limits: Limits{Rows: 3, Cell: 40, Bytes: 1 << 20, Results: 10}, CP: cp}
	hs := httptest.NewServer(wb.Handler(ctx, nil))
	t.Cleanup(hs.Close)
	return &harness{t: t, cp: cp, url: "ws" + strings.TrimPrefix(hs.URL, "http") + Path, db: db, user: user, prot: protocol, wb: wb}
}

func (h *harness) dial(header http.Header) (*browser, *http.Response, error) {
	ws, resp, err := websocket.Dial(h.t.Context(), h.url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		return nil, resp, err
	}
	h.t.Cleanup(func() { _ = ws.CloseNow() })
	return &browser{t: h.t, ws: ws}, resp, nil
}

func (h *harness) open(ticket, user, protocol string) (*browser, message) {
	h.t.Helper()
	b, _, err := h.dial(nil)
	if err != nil {
		h.t.Fatal(err)
	}
	b.send(message{Type: "open", Ticket: ticket, User: user, Protocol: protocol, Database: h.db})
	return b, b.read()
}

// common checks what every protocol does: refusals before the session,
// rows within the limits, errors and refused statements that leave the
// session open, statements reported, a ticket that opens once, and a
// termination that closes the workbench. It returns the open session.
func (h *harness) common(selectRows, selectWho, who string) *browser {
	t := h.t
	other := MySQL
	if h.prot == MySQL {
		other = PostgreSQL
	}
	if _, m := h.open("ticket", h.user, other); m.Type != "error" || m.Code != "NOT_SQL" {
		t.Fatalf("another protocol: %+v", m)
	}
	if _, m := h.open("ticket", "eve#app@db", h.prot); m.Type != "error" || m.Code != "REFUSED" {
		t.Fatalf("eve: %+v", m)
	}
	b, m := h.open("ticket", h.user, h.prot)
	if m.Type != "ready" || m.Protocol != h.prot {
		t.Fatalf("open: %+v", m)
	}
	if m = b.query(1, selectWho); m.Type != "result" || len(m.Results) != 1 || len(m.Results[0].Rows) != 1 ||
		!strings.HasPrefix(*m.Results[0].Rows[0][0], who) || m.Results[0].Rows[0][1] != nil || !m.Results[0].Clipped {
		t.Fatalf("who: %+v", m)
	}
	if m = b.query(2, selectRows); m.Type != "result" || len(m.Results) != 1 || len(m.Results[0].Rows) != 3 ||
		m.Results[0].RowCount != 5 || !m.Results[0].Truncated {
		t.Fatalf("rows: %+v", m)
	}
	if m = b.query(3, "SELECT * FROM nowhere"); m.Type != "error" || m.Code != "SQL_ERROR" || !strings.Contains(strings.ToLower(m.Message), "nowhere") {
		t.Fatalf("error: %+v", m)
	}
	if m = b.query(4, "DROP TABLE nowhere"); m.Type != "error" || m.Code != "SQL_ERROR" {
		t.Fatalf("refused: %+v", m)
	}
	if m = b.query(5, "SELECT 1"); m.Type != "result" {
		t.Fatalf("after the refusal: %+v", m)
	}
	_, statements := h.cp.snapshot()
	joined := strings.Join(statements, "\n")
	for _, s := range []string{selectRows, "DROP TABLE nowhere"} {
		if !strings.Contains(joined, s) {
			t.Fatalf("%q not reported: %q", s, statements)
		}
	}
	if _, m := h.open("ticket", h.user, h.prot); m.Type != "error" || m.Code != "REFUSED" {
		t.Fatalf("reused: %+v", m)
	}
	return b
}

// terminate has an administrator end the session: the workbench closes.
func (h *harness) terminate(b *browser) {
	t := h.t
	h.cp.mu.Lock()
	h.cp.terminate = true
	h.cp.mu.Unlock()
	if m := b.read(); m.Type != "closed" || m.Reason != "session_ended" {
		t.Fatalf("terminated: %+v", m)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ended, _ := h.cp.snapshot()
		if ended["conn-1"] != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session not ended")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, _, err := b.ws.Read(t.Context()); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("still open: %v", err)
	}
}

// TestWorkbenchAgainstPostgreSQL runs the workbench through the gateway's
// PostgreSQL server to a real server.
func TestWorkbenchAgainstPostgreSQL(t *testing.T) {
	admin := os.Getenv("BASTION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("BASTION_TEST_DATABASE_URL not set")
	}
	ctx := t.Context()
	ac, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ac.Close(context.Background()) }()
	role := fmt.Sprintf("wb_test_%d", time.Now().UnixNano())
	const password = "workbench pass"
	if _, err := ac.Exec(ctx, "SET password_encryption = 'scram-sha-256'"); err != nil {
		t.Fatal(err)
	}
	if _, err := ac.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, password)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ac.Exec(context.Background(), "DROP ROLE IF EXISTS "+role) })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)

	cp := &fakeCP{grant: dbcore.Grant{OrgID: "org", AssetName: "pg", Address: host, Port: p, Username: role,
		CredentialType: "password", Actions: []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops}}
	srv := &pg.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: 100 * time.Millisecond}
	h := newHarness(t, PostgreSQL, "bob#app@pg", strings.TrimPrefix(u.Path, "/"), cp, srv.Serve)

	// Another origin and the access relay open nothing.
	if _, resp, err := h.dial(http.Header{"Origin": {"https://evil.example"}}); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another origin: %v", err)
	}
	if _, resp, err := h.dial(http.Header{"X-Bastion-Entry": {"6c1b8a46-3f0e-4c64-8d8e-1f0f1d1d1d1d"}}); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("through a relay: %v", err)
	}
	b := h.common("SELECT g FROM generate_series(1, 5) g", "SELECT current_user AS who, NULL::text AS nothing, repeat('x', 50) AS long", role)

	// Each statement of a script answers, with its tag.
	m := b.query(10, "CREATE TEMP TABLE t (n int); INSERT INTO t VALUES (1), (2); SELECT count(*) FROM t")
	if m.Type != "result" || len(m.Results) != 3 || m.Results[1].Tag != "INSERT 0 2" || *m.Results[2].Rows[0][0] != "2" || m.Results[2].Tag != "SELECT 1" {
		t.Fatalf("script: %+v", m)
	}
	if m = b.query(14, "SELECT 1; DROP TABLE t"); m.Type != "error" {
		t.Fatalf("a refused statement in a script: %+v", m)
	}
	// A running query is cancelled at the server; the session goes on.
	b.send(message{Type: "query", ID: 11, SQL: "SELECT pg_sleep(30)"})
	time.Sleep(300 * time.Millisecond)
	if m = b.query(12, "SELECT 1"); m.Type != "error" || m.Code != "BUSY" {
		t.Fatalf("busy: %+v", m)
	}
	b.send(message{Type: "cancel", ID: 11})
	if m = b.read(); m.ID != 11 || m.Type != "error" || m.Code != "CANCELLED" {
		t.Fatalf("cancel: %+v", m)
	}
	if m = b.query(13, "SELECT 2"); m.Type != "result" {
		t.Fatalf("after cancel: %+v", m)
	}
	h.terminate(b)
}

// TestWorkbenchAgainstMySQL runs the workbench through the gateway's MySQL
// server to real servers: BASTION_TEST_MYSQL_URL (MySQL 8.4) and
// BASTION_TEST_MARIADB_URL (MariaDB 11.4).
func TestWorkbenchAgainstMySQL(t *testing.T) {
	ran := false
	for _, env := range []string{"BASTION_TEST_MYSQL_URL", "BASTION_TEST_MARIADB_URL"} {
		dsn := os.Getenv(env)
		if dsn == "" {
			continue
		}
		ran = true
		t.Run(env, func(t *testing.T) { againstMySQL(t, dsn) })
	}
	if !ran {
		t.Skip("BASTION_TEST_MYSQL_URL and BASTION_TEST_MARIADB_URL not set")
	}
}

func againstMySQL(t *testing.T, dsn string) {
	ctx := t.Context()
	acfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	role := fmt.Sprintf("wb%d", time.Now().UnixNano()%1_000_000_000)
	db := "wbdb_" + role
	const password = "workbench pass"
	for _, q := range []string{"CREATE USER '" + role + "'@'%' IDENTIFIED BY '" + password + "'", "CREATE DATABASE " + db,
		"GRANT ALL ON " + db + ".* TO '" + role + "'@'%'"} {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), "DROP USER '"+role+"'@'%'")
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+db)
	})
	// A direct sign-in over TLS fills caching_sha2_password's cache: the
	// gateway sends a password only over verified TLS.
	dcfg := mysqldriver.NewConfig()
	dcfg.User, dcfg.Passwd, dcfg.Net, dcfg.Addr, dcfg.TLSConfig = role, password, "tcp", acfg.Addr, "skip-verify"
	dc, _ := mysqldriver.NewConnector(dcfg)
	direct := sql.OpenDB(dc)
	if err := direct.PingContext(ctx); err != nil {
		t.Fatalf("direct sign-in: %v", err)
	}
	_ = direct.Close()
	host, portText, _ := net.SplitHostPort(acfg.Addr)
	port, _ := strconv.Atoi(portText)

	cp := &fakeCP{grant: dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: role, CredentialType: "password",
		Actions: []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops}}
	srv := &mysql.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: 100 * time.Millisecond}
	h := newHarness(t, MySQL, "bob#app@db", db, cp, srv.Serve)
	b := h.common("SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5",
		"SELECT CURRENT_USER() AS who, NULL AS nothing, REPEAT('x', 50) AS l", role+"@")
	m := b.query(10, "CREATE TABLE t (n int)")
	if m.Type != "result" || len(m.Results) != 1 || m.Results[0].Tag != "OK" {
		t.Fatalf("create: %+v", m)
	}
	if m = b.query(11, "SELECT DATABASE()"); m.Type != "result" || *m.Results[0].Rows[0][0] != db {
		t.Fatalf("database: %+v", m)
	}
	// A script runs whole (the MySQL driver answers only the results with
	// rows); the policies see every statement.
	if m = b.query(12, "INSERT INTO t VALUES (1), (2); SELECT count(*) FROM t"); m.Type != "result" || len(m.Results) == 0 || *m.Results[len(m.Results)-1].Rows[0][0] != "2" {
		t.Fatalf("script: %+v", m)
	}
	if m = b.query(13, "SELECT 1; DROP TABLE t"); m.Type != "error" {
		t.Fatalf("a refused statement in a script: %+v", m)
	}
	h.terminate(b)

	// The MySQL driver cancels a query by closing its connection: the
	// session ends, and the console opens another.
	h.cp.mu.Lock()
	h.cp.used, h.cp.terminate = false, false
	h.cp.mu.Unlock()
	b, m = h.open("ticket", h.user, MySQL)
	if m.Type != "ready" {
		t.Fatalf("reopen: %+v", m)
	}
	b.send(message{Type: "query", ID: 20, SQL: "SELECT SLEEP(30)"})
	time.Sleep(300 * time.Millisecond)
	b.send(message{Type: "cancel", ID: 20})
	if m = b.read(); m.Type != "closed" || m.Reason != "connection_lost" && m.Reason != "session_ended" {
		t.Fatalf("cancel: %+v", m)
	}
}

// TestWorkbenchAgainstClickHouse runs the workbench through the gateway's
// MySQL server to ClickHouse's MySQL interface (ADR-0100):
// BASTION_TEST_CLICKHOUSE_URL is user:password@host:port.
func TestWorkbenchAgainstClickHouse(t *testing.T) {
	raw := os.Getenv("BASTION_TEST_CLICKHOUSE_URL")
	if raw == "" {
		t.Skip("BASTION_TEST_CLICKHOUSE_URL not set")
	}
	creds, addr, _ := strings.Cut(raw, "@")
	user, password, _ := strings.Cut(creds, ":")
	host, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	cp := &fakeCP{grant: dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: user, CredentialType: "password",
		Actions: []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops}}
	srv := &mysql.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: 100 * time.Millisecond}
	h := newHarness(t, MySQL, "bob#app@db", "default", cp, srv.Serve)
	b := h.common("SELECT number FROM system.numbers LIMIT 5",
		"SELECT currentUser() AS who, NULL AS nothing, repeat('x', 50) AS l", user)
	table := fmt.Sprintf("wb%d", time.Now().UnixNano()%1_000_000_000)
	if m := b.query(10, "CREATE TABLE "+table+" (n UInt32) ENGINE = Memory"); m.Type != "result" {
		t.Fatalf("create: %+v", m)
	}
	if m := b.query(11, "INSERT INTO "+table+" VALUES (1), (2)"); m.Type != "result" {
		t.Fatalf("insert: %+v", m)
	}
	if m := b.query(12, "SELECT count() FROM "+table); m.Type != "result" || *m.Results[0].Rows[0][0] != "2" {
		t.Fatalf("count: %+v", m)
	}
	if m := b.query(13, "DROP TABLE "+table); m.Type != "error" {
		t.Fatalf("a refused statement: %+v", m)
	}
	h.terminate(b)
}
