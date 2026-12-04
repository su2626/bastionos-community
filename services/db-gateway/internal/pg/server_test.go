// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// fakeCP is the control plane: one token, for one user name.
type fakeCP struct {
	mu         sync.Mutex
	grant      Grant
	refuse     map[string]string // token -> error code
	started    []string
	ended      map[string]string
	statements []string
	policies   map[string]string // statement -> action of the policy that matched
	terminate  bool
	recordDown bool // statements cannot be recorded
}

func (c *fakeCP) Database(_ context.Context, token, user, _ string) (Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if code, ok := c.refuse[token]; ok {
		return Grant{}, &APIError{Status: 403, Code: code}
	}
	if token != "bdt_good" || user != "bob#app@pg" {
		return Grant{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	g := c.grant
	g.ID = fmt.Sprintf("conn-%d", len(c.started)+len(c.ended)+1)
	return g, nil
}

func (c *fakeCP) Start(_ context.Context, g Grant) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = append(c.started, g.ID)
	return nil
}

func (c *fakeCP) End(_ context.Context, g Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended[g.ID] = reason
	return nil
}

func (c *fakeCP) Heartbeat(context.Context, Grant) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminate, nil
}

func (c *fakeCP) Commands(_ context.Context, _ Grant, items []CommandItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recordDown {
		return errors.New("control plane unreachable")
	}
	for _, it := range items {
		if it.Source != "sql" || it.Channel != 1 || it.ID == "" {
			return errors.New("bad item")
		}
		c.statements = append(c.statements, it.Command)
		if it.Policy != nil {
			if c.policies == nil {
				c.policies = map[string]string{}
			}
			c.policies[it.Command] = it.Policy.Action
		}
	}
	return nil
}

func (c *fakeCP) snapshot() (started int, ended map[string]string, statements []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, v := range c.ended {
		out[k] = v
	}
	return len(c.started), out, append([]string(nil), c.statements...)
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
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

// TestGatewayAgainstPostgreSQL runs psql-like clients (pgx) through the
// gateway to a real server: token sign-in, simple and extended queries,
// COPY, cancel, statements reported, refusals and termination.
func TestGatewayAgainstPostgreSQL(t *testing.T) {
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
	role := fmt.Sprintf("gw_test_%d", time.Now().UnixNano())
	const password = "account pass'word"
	if _, err := ac.Exec(ctx, "SET password_encryption = 'scram-sha-256'"); err != nil {
		t.Fatal(err)
	}
	if _, err := ac.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, strings.ReplaceAll(password, "'", "''"))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ac.Exec(context.Background(), "DROP ROLE IF EXISTS "+role) })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	db := strings.TrimPrefix(u.Path, "/")

	cp := &fakeCP{ended: map[string]string{}, refuse: map[string]string{"bdt_denied": "ACCESS_DENIED"},
		grant: Grant{OrgID: "org", AssetName: "pg", Address: host, Port: p, Username: role, CredentialType: "password",
			Actions: []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour)}}
	srv := &Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: 100 * time.Millisecond}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(sctx, ln) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	gwPort := ln.Addr().(*net.TCPAddr).Port
	dsn := func(user, token, sslmode string) string {
		return fmt.Sprintf("host=127.0.0.1 port=%d dbname=%s user='%s' password='%s' sslmode=%s", gwPort, db, user, token, sslmode)
	}

	// A client signs in with its token and works as the account.
	c, err := pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require"))
	if err != nil {
		t.Fatal(err)
	}
	var who string
	if err := c.QueryRow(ctx, "SELECT current_user").Scan(&who); err != nil || who != role {
		t.Fatalf("current_user %q %v", who, err)
	}
	var n int
	if err := c.QueryRow(ctx, "SELECT $1::int + 1", 41).Scan(&n); err != nil || n != 42 {
		t.Fatalf("extended query %d %v", n, err)
	}
	var copied strings.Builder
	if _, err := c.PgConn().CopyTo(ctx, &copied, "COPY (SELECT generate_series(1, 3)) TO STDOUT"); err != nil || copied.String() != "1\n2\n3\n" {
		t.Fatalf("copy %q %v", copied.String(), err)
	}
	// A cancel request reaches the server through the gateway.
	start := time.Now()
	go func() {
		time.Sleep(300 * time.Millisecond)
		if err := c.PgConn().CancelRequest(ctx); err != nil {
			t.Errorf("cancel request: %v", err)
		}
	}()
	_, err = c.Exec(ctx, "SELECT pg_sleep(20)")
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "57014" || time.Since(start) > 10*time.Second {
		t.Fatalf("cancel: %v after %s", err, time.Since(start))
	}
	// A password in a statement reaches the server but not the record.
	if _, err := c.Exec(ctx, "ALTER ROLE "+role+" PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"'"); err != nil {
		t.Fatalf("alter role: %v", err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, ended, _ := cp.snapshot()
		return ended["conn-1"] == "client_closed"
	})
	_, _, statements := cp.snapshot()
	for _, want := range []string{"SELECT current_user", "SELECT $1::int + 1", "COPY (SELECT generate_series(1, 3)) TO STDOUT", "SELECT pg_sleep(20)", "ALTER ROLE " + role + " PASSWORD '***'"} {
		found := false
		for _, s := range statements {
			found = found || s == want
		}
		if !found {
			t.Errorf("statement %q not reported: %q", want, statements)
		}
	}

	// Command policies: a refused statement never reaches the server,
	// whether sent as a query or prepared; the session goes on.
	const tricky = `it's \ $bastionos_refusal$; $$ x`
	cp.mu.Lock()
	cp.grant.CommandPolicies = []cmdpolicy.Rule{
		{ID: "p1", Name: "No drop", Version: 2, Priority: 10, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^drop\s+table\b`}, IgnoreCase: true},
		{ID: "p2", Name: "Catalog", Version: 1, Priority: 20, Action: cmdpolicy.ActionAlert, Match: cmdpolicy.MatchContains, Patterns: []string{"pg_catalog"}, IgnoreCase: true},
		{ID: "p3", Name: tricky, Version: 1, Priority: 30, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchExact, Patterns: []string{"truncate keep"}, IgnoreCase: true},
	}
	cp.mu.Unlock()
	c, err = pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "CREATE TEMP TABLE keep (x int)"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "select 1; DROP  TABLE keep")
	if !errors.As(err, &pe) || pe.Code != "42501" || pe.Message != `command refused by the BastionOS policy "No drop"` {
		t.Fatalf("refused query: %v", err)
	}
	_, err = c.Exec(ctx, "drop table keep -- $1", 1)
	if !errors.As(err, &pe) || pe.Code != "22P02" || !strings.Contains(pe.Message, `command refused by the BastionOS policy "No drop"`) {
		t.Fatalf("refused prepared statement: %v", err)
	}
	if _, err := c.Exec(ctx, "INSERT INTO keep VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	// A policy's name cannot get out of the statement that refuses.
	for _, args := range [][]any{nil, {1}} {
		q := "TRUNCATE keep"
		if args != nil {
			q += " -- $1"
		}
		_, err = c.Exec(ctx, q, args...)
		if !errors.As(err, &pe) || !strings.Contains(pe.Message, dbcore.Refusal(tricky)) {
			t.Fatalf("refused by %q (%v): %v", tricky, args, err)
		}
	}
	if err := c.QueryRow(ctx, "SELECT count(*) FROM keep").Scan(&n); err != nil || n != 1 {
		t.Fatalf("the table was dropped: %d %v", n, err)
	}
	if err := c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_namespace").Scan(&n); err != nil || n == 0 {
		t.Fatalf("alerted statement: %d %v", n, err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return len(cp.policies) == 5
	})
	cp.mu.Lock()
	got := maps.Clone(cp.policies)
	cp.grant.CommandPolicies = []cmdpolicy.Rule{{ID: "bad", Name: "Bad", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{"("}}}
	cp.mu.Unlock()
	want := map[string]string{"select 1; DROP  TABLE keep": "deny", "drop table keep -- $1": "deny", "SELECT count(*) FROM pg_catalog.pg_namespace": "alert",
		"TRUNCATE keep": "deny", "TRUNCATE keep -- $1": "deny"}
	if !maps.Equal(got, want) {
		t.Fatalf("policies recorded: %v", got)
	}
	// A grant whose policies do not compile refuses the connection.
	if _, err := pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require")); err == nil {
		t.Fatal("connection with unreadable policies accepted")
	}
	cp.mu.Lock()
	cp.grant.CommandPolicies = nil
	cp.mu.Unlock()

	// A statement that cannot be recorded never reaches the server, as a
	// query or prepared; the session goes on (ADR-0049).
	c, err = pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "CREATE TEMP TABLE unrecorded (x int)"); err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	cp.recordDown = true
	cp.mu.Unlock()
	for _, args := range [][]any{nil, {1}} {
		q := "INSERT INTO unrecorded VALUES (1)"
		if args != nil {
			q = "INSERT INTO unrecorded VALUES ($1)"
		}
		_, err = c.Exec(ctx, q, args...)
		if !errors.As(err, &pe) || !strings.Contains(pe.Message, dbcore.NotRecorded) {
			t.Fatalf("unrecorded statement (%v): %v", args, err)
		}
	}
	cp.mu.Lock()
	cp.recordDown = false
	cp.mu.Unlock()
	if err := c.QueryRow(ctx, "SELECT count(*) FROM unrecorded").Scan(&n); err != nil || n != 0 {
		t.Fatalf("an unrecorded statement ran: %d rows, %v", n, err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// Each execution of a prepared statement is recorded with its
	// parameters, values clipped, credentials hidden; one that cannot be
	// recorded never reaches the server and ends the connection.
	table := "gw_exec_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err := ac.Exec(ctx, "CREATE TABLE "+table+" (x text); GRANT INSERT, SELECT ON "+table+" TO "+role); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = ac.Exec(context.Background(), "DROP TABLE "+table) }()
	c, err = pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require"))
	if err != nil {
		t.Fatal(err)
	}
	insert := "INSERT INTO " + table + " VALUES ($1)"
	long := strings.Repeat("é", 200)
	for _, v := range []string{"it's one", "two", long} {
		if _, err := c.Exec(ctx, insert, v); err != nil {
			t.Fatalf("execution %q: %v", v, err)
		}
	}
	if _, err := c.Exec(ctx, "SELECT set_config('app.secret', $1, false) AS password", "hunter2"); err != nil {
		t.Fatal(err)
	}
	_, _, statements = cp.snapshot()
	var executions []string
	for _, st := range statements {
		if strings.HasPrefix(st, insert+"\n-- parameters: ") {
			executions = append(executions, strings.TrimPrefix(st, insert+"\n-- parameters: "))
		}
	}
	if want := []string{"$1 = 'it''s one'", "$1 = 'two'", "$1 = '" + strings.Repeat("é", 128) + "…'"}; !slices.Equal(executions, want) {
		t.Fatalf("executions recorded: %q, want %q", executions, want)
	}
	if !slices.Contains(statements, "SELECT set_config('app.secret', $1, false) AS password\n-- parameters: $1 = '***'") {
		t.Fatalf("a credential parameter recorded: %q", statements)
	}
	// A Parse the server refuses (the name is taken) leaves the statement
	// it had: its executions are still recorded as that one, credentials
	// masked. A statement prepared in SQL has its values masked.
	pc := c.PgConn()
	if _, err := pc.Prepare(ctx, "setpw", "SELECT set_config('app.secret', $1, false) AS password", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.Prepare(ctx, "setpw", "SELECT $1::text", nil); err == nil {
		t.Fatal("a statement prepared twice")
	}
	if _, err := pc.Prepare(ctx, "setpw", "", nil); err == nil {
		t.Fatal("a statement prepared twice")
	}
	if err := pc.ExecPrepared(ctx, "setpw", [][]byte{[]byte("hunter3")}, nil, nil).Read().Err; err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "PREPARE sqlprep(text) AS SELECT $1"); err != nil {
		t.Fatal(err)
	}
	if err := pc.ExecPrepared(ctx, "sqlprep", [][]byte{[]byte("hunter4")}, nil, nil).Read().Err; err != nil {
		t.Fatal(err)
	}
	_, _, statements = cp.snapshot()
	joined := strings.Join(statements, "\n")
	if strings.Contains(joined, "hunter3") || strings.Contains(joined, "hunter4") ||
		!slices.Contains(statements, "SELECT set_config('app.secret', $1, false) AS password\n-- parameters: $1 = '***'") ||
		!slices.Contains(statements, "-- prepared statement \"sqlprep\", not prepared through BastionOS\n-- parameters: $1 = '***'") {
		t.Fatalf("a refused Parse or a statement prepared in SQL: %q", statements)
	}
	cp.mu.Lock()
	cp.recordDown = true
	cp.mu.Unlock()
	if _, err := c.Exec(ctx, insert, "unrecorded"); err == nil {
		t.Fatal("an unrecorded execution succeeded")
	}
	cp.mu.Lock()
	cp.recordDown = false
	cp.mu.Unlock()
	_ = c.Close(ctx)
	if err := ac.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE x = 'unrecorded'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("an unrecorded execution ran: %d rows, %v", n, err)
	}
	waitFor(t, func() bool {
		_, ended, _ := cp.snapshot()
		for _, r := range ended {
			if r == "statement_not_recorded" {
				return true
			}
		}
		return false
	})

	// Refusals: no TLS, a wrong token, a user name without a target, a policy.
	refused := func(conn, state, text string) {
		t.Helper()
		_, err := pgx.Connect(ctx, conn)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != state || !strings.Contains(pe.Message, text) {
			t.Fatalf("%s: %v", conn, err)
		}
	}
	refused(dsn("bob#app@pg", "bdt_good", "disable"), "28000", "encrypted")
	refused(dsn("bob#app@pg", "bdt_wrong", "require"), "28P01", "token")
	refused(dsn("bob", "bdt_good", "require"), "28000", "<user>#<account>@<asset>")
	refused(dsn("bob#app@pg", "bdt_denied", "require"), "28000", "Access denied")
	refused(dsn("bob#app@pg", "bdt_good", "require")+" replication=database", "28000", "Replication")
	refused(dsn("bob#app@pg", "bdt_good", "require")+" options='-c role=postgres'", "28000", "options startup parameter")

	// The account's password is wrong: the client learns nothing more. (A
	// server that trusts every client, as in CI, cannot tell.)
	direct := fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=wrong sslmode=disable", host, p, db, role)
	if dc, err := pgx.Connect(ctx, direct); err == nil {
		_ = dc.Close(ctx)
		t.Log("the server trusts its clients: wrong account password not tested")
	} else {
		srv.Vault = fakeVault{"not the password"}
		refused(dsn("bob#app@pg", "bdt_good", "require"), "28000", "could not sign in")
		srv.Vault = fakeVault{password}
	}

	// An administrator ends the session.
	c, err = pgx.Connect(ctx, dsn("bob#app@pg", "bdt_good", "require"))
	if err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	cp.terminate = true
	cp.mu.Unlock()
	waitFor(t, func() bool {
		_, ended, _ := cp.snapshot()
		for _, r := range ended {
			if r == ReasonTerminated {
				return true
			}
		}
		return false
	})
	if err := c.Ping(ctx); err == nil {
		t.Fatal("terminated session still answers")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 100 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestClip(t *testing.T) {
	long := strings.Repeat("é", dbcore.MaxStatementLen)
	got, cut := dbcore.Clip(long)
	if !cut || len(got) > dbcore.MaxStatementLen || !strings.HasPrefix(long, got) {
		t.Fatalf("clip: %d %v", len(got), cut)
	}
	if got, cut := dbcore.Clip("SELECT 1\x00"); got != "SELECT 1" || cut {
		t.Fatalf("clip: %q", got)
	}
}

func TestMD5Password(t *testing.T) {
	// "md5" || md5(md5(password || user) || salt), computed independently.
	if got := md5Password("alice", "secret", []byte{1, 2, 3, 4}); got != "md598a0412b9c31436fc53776e863350083" {
		t.Fatalf("md5: %q", got)
	}
}

// TestSCRAM checks the client side against the example of RFC 7677.
func TestSCRAM(t *testing.T) {
	c := &scramClient{password: "pencil", nonce: "rOprNGfwEbeRWgbNEkqO", firstBare: "n=user,r=rOprNGfwEbeRWgbNEkqO"}
	final, err := c.clientFinal([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	if string(final) != "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=" {
		t.Fatalf("client final %s", final)
	}
	if !c.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")) || c.verify([]byte("v=AAAA")) {
		t.Fatal("server signature")
	}
	// A nonce the client did not start is refused.
	if _, err := c.clientFinal([]byte("r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")); err == nil {
		t.Fatal("foreign nonce accepted")
	}
}

// TestUpstreamTLS: the link to a server is protected as the mode says;
// only verify-full verifies the certificate, for the asset's address.
func TestUpstreamTLS(t *testing.T) {
	serverCfg := selfSigned(t)
	leaf, err := x509.ParseCertificate(serverCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cases := []struct {
		name, mode, host string
		offer            byte
		roots            *x509.CertPool
		want             dbcore.Link
		fail             bool
	}{
		{"prefer without TLS", UpstreamPrefer, "localhost", 'N', nil, dbcore.LinkPlain, false},
		{"default is prefer", "", "localhost", 'N', nil, dbcore.LinkPlain, false},
		{"require without TLS", UpstreamRequire, "localhost", 'N', nil, 0, true},
		{"verify-full without TLS", UpstreamVerifyFull, "localhost", 'N', nil, 0, true},
		{"prefer with TLS", UpstreamPrefer, "localhost", 'S', nil, dbcore.LinkEncrypted, false},
		{"require with TLS", UpstreamRequire, "other", 'S', nil, dbcore.LinkEncrypted, false},
		{"verify-full, trusted", UpstreamVerifyFull, "localhost", 'S', roots, dbcore.LinkVerified, false},
		{"verify-full, unknown issuer", UpstreamVerifyFull, "localhost", 'S', nil, 0, true},
		{"verify-full, other name", UpstreamVerifyFull, "db.example.org", 'S', roots, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			go func() {
				defer func() { _ = server.Close() }()
				var req [8]byte
				if _, err := io.ReadFull(server, req[:]); err != nil {
					return
				}
				_, _ = server.Write([]byte{c.offer})
				if c.offer == 'S' {
					_ = tls.Server(server, serverCfg).Handshake()
				}
			}()
			s := &Server{Upstream: Upstream{Mode: c.mode, Roots: c.roots}}
			_, lk, err := s.serverTLS(t.Context(), client, c.host, dbcore.Credentials{})
			if c.fail {
				if err == nil {
					t.Fatalf("link %v, want a refusal", lk)
				}
				return
			}
			if err != nil || lk != c.want {
				t.Fatalf("link %v %v, want %v", lk, err, c.want)
			}
		})
	}
}
