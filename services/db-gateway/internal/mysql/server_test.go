// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- mysql_native_password is defined with SHA-1
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"

	"github.com/go-sql-driver/mysql"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// fakeCP is the control plane: one token, for one user name.
type fakeCP struct {
	mu         sync.Mutex
	grant      dbcore.Grant
	refuse     map[string]string // token -> error code
	started    []string
	ended      map[string]string
	statements []string
	redacted   int
	policies   map[string]string // statement -> action of the policy that matched
	terminate  bool
	recordDown bool // statements cannot be recorded
}

func (c *fakeCP) Database(_ context.Context, token, user, _ string) (dbcore.Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if code, ok := c.refuse[token]; ok {
		return dbcore.Grant{}, &dbcore.APIError{Status: 403, Code: code}
	}
	if token != "bdt_good" || user != "bob#app@db" {
		return dbcore.Grant{}, &dbcore.APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	g := c.grant
	g.ID = fmt.Sprintf("conn-%d", len(c.started)+len(c.ended)+1)
	return g, nil
}

func (c *fakeCP) Start(_ context.Context, g dbcore.Grant) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = append(c.started, g.ID)
	return nil
}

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
	if c.recordDown {
		return errors.New("control plane unreachable")
	}
	for _, it := range items {
		if it.Source != "sql" || it.Channel != 1 || it.ID == "" {
			return errors.New("bad item")
		}
		c.statements = append(c.statements, it.Command)
		if it.Redacted {
			c.redacted++
		}
		if it.Policy != nil {
			if c.policies == nil {
				c.policies = map[string]string{}
			}
			c.policies[it.Command] = it.Policy.Action
		}
	}
	return nil
}

func (c *fakeCP) snapshot() (ended map[string]string, statements []string, redacted int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, v := range c.ended {
		out[k] = v
	}
	return out, append([]string(nil), c.statements...), c.redacted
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

// TestScrambles checks the answers as a server does, from what it stores.
func TestScrambles(t *testing.T) {
	nonce := []byte("0123456789abcdefghij")
	// mysql_native_password: the server stores SHA1(SHA1(password)).
	h1 := sha1.Sum([]byte("secret")) // #nosec G401 -- the protocol's own hash
	stored := sha1.Sum(h1[:])        // #nosec G401 -- the protocol's own hash
	resp := nativeScramble(nonce, "secret")
	mask := sha1.Sum(append(append([]byte(nil), nonce...), stored[:]...)) // #nosec G401 -- the protocol's own hash
	for i := range mask {
		mask[i] ^= resp[i]
	}
	if got := sha1.Sum(mask[:]); got != stored { // #nosec G401 -- the protocol's own hash
		t.Fatal("native scramble does not verify")
	}
	// caching_sha2_password: the server keeps SHA256(SHA256(password)).
	s1 := sha256.Sum256([]byte("secret"))
	s2 := sha256.Sum256(s1[:])
	resp = cachingScramble(nonce, "secret")
	m := sha256.Sum256(append(append([]byte(nil), s2[:]...), nonce...))
	for i := range m {
		m[i] ^= resp[i]
	}
	if got := sha256.Sum256(m[:]); got != s2 {
		t.Fatal("caching_sha2 scramble does not verify")
	}
	if nativeScramble(nonce, "") != nil || cachingScramble(nonce, "") != nil {
		t.Fatal("an empty password is sent empty")
	}
}

func TestHandshakeRoundTrip(t *testing.T) {
	g := greeting{version: serverVersion, connID: 42, caps: gatewayCaps, charset: charsetUTF8MB4, status: 2,
		scramble: []byte("0123456789abcdefghij"), plugin: pluginCaching}
	back, err := parseGreeting(g.encode())
	if err != nil || back.connID != 42 || back.caps != gatewayCaps || !bytes.Equal(back.scramble, g.scramble) || back.plugin != pluginCaching || back.version != serverVersion {
		t.Fatalf("greeting %+v %v", back, err)
	}
	r := response{caps: gatewayCaps &^ capSSL, maxPacket: 1 << 24, charset: 45, user: "bob#app@db", auth: []byte{1, 2, 3},
		database: "shop", plugin: pluginNative, attrs: []byte{3, 'a', 'b', 'c', 1, 'x'}}
	rb, err := parseResponse(r.encode())
	if err != nil || rb.user != r.user || !bytes.Equal(rb.auth, r.auth) || rb.database != "shop" || rb.plugin != pluginNative || !bytes.Equal(rb.attrs, r.attrs) {
		t.Fatalf("response %+v %v", rb, err)
	}
	// Without lenenc auth data or plugin names, as an older server needs.
	r.caps &^= capPluginAuthLenenc | capPluginAuth | capConnectAttrs
	if rb, err = parseResponse(r.encode()); err != nil || !bytes.Equal(rb.auth, r.auth) || rb.database != "shop" || rb.plugin != "" {
		t.Fatalf("old response %+v %v", rb, err)
	}
	ssl := response{caps: gatewayCaps, maxPacket: 1 << 24, charset: 45, sslRequest: true}
	if rb, err = parseResponse(ssl.encode()); err != nil || !rb.sslRequest {
		t.Fatalf("ssl request %+v %v", rb, err)
	}
	if _, err := parseResponse([]byte{1, 2}); err == nil {
		t.Fatal("a short response must fail")
	}
	// A length beyond the payload fails rather than reading past it.
	bad := append(binary4(gatewayCaps), make([]byte, 28)...)
	bad = append(bad, 'u', 0, 0xfc, 0xff, 0xff)
	if _, err := parseResponse(bad); err == nil {
		t.Fatal("an overlong auth length must fail")
	}
}

func binary4(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }

// TestAuthenticate plays servers asking for each kind of answer.
func TestAuthenticate(t *testing.T) {
	ok := []byte{0, 0, 0, 2, 0, 0, 0}
	nonce := []byte("abcdefghij0123456789")
	cases := []struct {
		name     string
		plugin   string
		verified bool
		server   [][]byte // packets the server sends, each after reading one answer but the first
		want     [][]byte // what the gateway must answer
		err      error
	}{
		{"fast path", pluginCaching, false, [][]byte{{1, 3}, ok}, nil, nil},
		{"full authentication, verified", pluginCaching, true, [][]byte{{1, 4}, ok}, [][]byte{[]byte("pw\x00")}, nil},
		{"full authentication, not verified", pluginCaching, false, [][]byte{{1, 4}}, nil, errFullAuth},
		{"switch to native", pluginCaching, false, [][]byte{append(append([]byte{0xfe}, "mysql_native_password\x00"...), append(nonce, 0)...), ok},
			[][]byte{nativeScramble(nonce, "pw")}, nil},
		{"switch to clear text, not verified", pluginNative, false, [][]byte{[]byte("\xfemysql_clear_password\x00")}, nil, errFullAuth},
		{"switch to clear text, verified", pluginNative, true, [][]byte{[]byte("\xfemysql_clear_password\x00"), ok}, [][]byte{[]byte("pw\x00")}, nil},
		{"unknown plugin", pluginNative, true, [][]byte{[]byte("\xfeclient_ed25519\x00")}, nil, nil},
		{"refused", pluginNative, false, [][]byte{errPacket(1045, "28000", "Access denied")}, nil, errServerAuth},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw, srv := net.Pipe()
			defer func() { _ = gw.Close() }()
			got := make(chan [][]byte, 1)
			go func() {
				defer func() { _ = srv.Close() }()
				var answers [][]byte
				seq := byte(2)
				for i, p := range c.server {
					if i > 0 && len(answers) < len(c.want) {
						a, err := readPacket(srv, 1<<16)
						if err != nil {
							break
						}
						answers = append(answers, a.payload)
						seq = a.seq + 1
					}
					if writePacket(srv, seq, p) != nil {
						break
					}
					seq++
				}
				got <- answers
			}()
			okp, _, err := authenticate(gw, c.plugin, "pw", c.verified)
			switch {
			case c.name == "unknown plugin":
				if err == nil || !strings.Contains(err.Error(), "client_ed25519") {
					t.Fatalf("err %v", err)
				}
			case c.err != nil:
				if !errors.Is(err, c.err) {
					t.Fatalf("err %v, want %v", err, c.err)
				}
			default:
				if err != nil || !bytes.Equal(okp, ok) {
					t.Fatalf("ok %v %v", okp, err)
				}
			}
			_ = gw.Close()
			answers := <-got
			if c.err == nil && c.name != "unknown plugin" && fmt.Sprint(answers) != fmt.Sprint(c.want) {
				t.Fatalf("answers %q, want %q", answers, c.want)
			}
		})
	}
}

func TestKillRewrite(t *testing.T) {
	s := &Server{}
	g := dbcore.Grant{OrgID: "o", Address: "db", Port: 3306, Username: "app"}
	s.sessions.Store(uint32(77), &killTarget{org: "o", server: "db:3306", username: "app", thread: 9001})
	s.sessions.Store(uint32(78), &killTarget{org: "o", server: "db:3306", username: "other", thread: 9002})
	s.sessions.Store(uint32(79), &killTarget{}) // not signed in yet
	cases := map[string]string{
		"KILL QUERY 77":         "KILL QUERY 9001",
		"  kill query 77 ;":     "KILL QUERY 9001",
		"KILL 77":               "KILL CONNECTION 9001",
		"KILL CONNECTION 77":    "KILL CONNECTION 9001",
		"KILL QUERY 78":         "KILL QUERY 78", // another account's connection
		"KILL QUERY 79":         "KILL QUERY 79",
		"KILL QUERY 80":         "KILL QUERY 80", // not the gateway's
		"SELECT 1; KILL 77":     "SELECT 1; KILL 77",
		"KILL QUERY 4294967296": "KILL QUERY 4294967296",
	}
	for in, want := range cases {
		if got, _ := s.killRewrite(in, g); got != want {
			t.Errorf("killRewrite(%q) = %q, want %q", in, got, want)
		}
	}
	if got, _ := s.killRewrite("KILL QUERY 77", dbcore.Grant{OrgID: "o", Address: "db2", Port: 3306, Username: "app"}); got != "KILL QUERY 77" {
		t.Errorf("another server: %q", got)
	}
}

// TestGatewayAgainstMySQL runs a MySQL driver through the gateway to real
// servers: BASTION_TEST_MYSQL_URL (MySQL 8.4) and BASTION_TEST_MARIADB_URL
// (MariaDB 11.4), administrator DSNs such as root:root@tcp(127.0.0.1:3306)/.
func TestGatewayAgainstMySQL(t *testing.T) {
	ran := false
	for _, env := range []string{"BASTION_TEST_MYSQL_URL", "BASTION_TEST_MARIADB_URL"} {
		dsn := os.Getenv(env)
		if dsn == "" {
			continue
		}
		ran = true
		t.Run(env, func(t *testing.T) { againstServer(t, dsn) })
	}
	if !ran {
		t.Skip("BASTION_TEST_MYSQL_URL and BASTION_TEST_MARIADB_URL not set")
	}
}

func againstServer(t *testing.T, dsn string) {
	ctx := t.Context()
	acfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	role := fmt.Sprintf("gw%d", time.Now().UnixNano()%1_000_000_000)
	db := "gwdb_" + role
	const password = "account pass'word"
	quoted := "'" + strings.ReplaceAll(password, "'", "''") + "'"
	for _, q := range []string{"CREATE USER '" + role + "'@'%' IDENTIFIED BY " + quoted, "CREATE DATABASE " + db,
		"GRANT ALL ON " + db + ".* TO '" + role + "'@'%'"} {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), "DROP USER '"+role+"'@'%'")
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+db)
	})
	var plugin string
	if err := admin.QueryRowContext(ctx, "SELECT plugin FROM mysql.user WHERE user = ?", role).Scan(&plugin); err != nil {
		t.Fatal(err)
	}
	host, portText, _ := net.SplitHostPort(acfg.Addr)
	port, _ := strconv.Atoi(portText)

	cp := &fakeCP{ended: map[string]string{}, refuse: map[string]string{"bdt_denied": "ACCESS_DENIED"},
		grant: dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: role, CredentialType: "password",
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
	open := func(user, token, tlsMode string) *sql.DB {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName, cfg.TLSConfig = user, token, "tcp", ln.Addr().String(), db, tlsMode
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		d := sql.OpenDB(c)
		t.Cleanup(func() { _ = d.Close() })
		return d
	}

	if plugin == pluginCaching {
		// The server has not seen the password yet: it asks for it, which
		// the gateway sends only over verified TLS.
		err := open("bob#app@db", "bdt_good", "skip-verify").PingContext(ctx)
		if err == nil || !strings.Contains(err.Error(), "could not sign in") {
			t.Fatalf("cold cache: %v", err)
		}
		// A direct sign-in over TLS fills the server's cache.
		dcfg := mysql.NewConfig()
		dcfg.User, dcfg.Passwd, dcfg.Net, dcfg.Addr, dcfg.TLSConfig = role, password, "tcp", acfg.Addr, "skip-verify"
		dc, _ := mysql.NewConnector(dcfg)
		direct := sql.OpenDB(dc)
		if err := direct.PingContext(ctx); err != nil {
			t.Fatalf("direct sign-in: %v", err)
		}
		_ = direct.Close()
	}

	// A client signs in with its token and works as the account.
	client := open("bob#app@db", "bdt_good", "skip-verify")
	a, err := client.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var who, current string
	if err := a.QueryRowContext(ctx, "SELECT CURRENT_USER(), DATABASE()").Scan(&who, &current); err != nil || !strings.HasPrefix(who, role+"@") || current != db {
		t.Fatalf("current_user %q %q %v", who, current, err)
	}
	var n int
	if err := a.QueryRowContext(ctx, "SELECT ? + 1", 41).Scan(&n); err != nil || n != 42 {
		t.Fatalf("prepared statement %d %v", n, err)
	}
	// Each execution of a prepared statement is recorded with its
	// parameters, decoded from the binary protocol.
	st, err := a.PrepareContext(ctx, "SELECT CONCAT(?, ?, ?)")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]any{{"it's", 7, 1.5}, {"b", -3, nil}} {
		var out sql.NullString
		if err := st.QueryRowContext(ctx, args...).Scan(&out); err != nil {
			t.Fatalf("execution %v: %v", args, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Ctrl+C in a client: KILL QUERY of the connection ID it was given,
	// sent on another connection, reaches the right server thread.
	var thread uint32
	if err := a.QueryRowContext(ctx, "SELECT CONNECTION_ID()").Scan(&thread); err != nil {
		t.Fatal(err)
	}
	var gwID uint32
	srv.sessions.Range(func(k, v any) bool {
		kt := v.(*killTarget)
		kt.mu.Lock()
		defer kt.mu.Unlock()
		if kt.thread == thread {
			gwID = k.(uint32)
		}
		return gwID == 0
	})
	if gwID == 0 || gwID == thread {
		t.Fatalf("gateway connection ID %d for thread %d", gwID, thread)
	}
	start := time.Now()
	go func() {
		time.Sleep(300 * time.Millisecond)
		b, err := client.Conn(ctx)
		if err != nil {
			t.Errorf("second connection: %v", err)
			return
		}
		defer func() { _ = b.Close() }()
		if _, err := b.ExecContext(ctx, "KILL QUERY "+strconv.FormatUint(uint64(gwID), 10)); err != nil {
			t.Errorf("kill query: %v", err)
		}
	}()
	_, _ = a.ExecContext(ctx, "SELECT SLEEP(20)")
	if time.Since(start) > 10*time.Second {
		t.Fatalf("KILL QUERY did not interrupt the query (%s)", time.Since(start))
	}
	// A password in a statement reaches the server but not the record.
	var version string
	if err := a.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	change, changed := "ALTER USER CURRENT_USER() IDENTIFIED BY "+quoted, "ALTER USER CURRENT_USER() IDENTIFIED BY '***'"
	if strings.Contains(version, "MariaDB") {
		change, changed = "SET PASSWORD = PASSWORD("+quoted+")", "SET PASSWORD = PASSWORD('***')"
	}
	if _, err := a.ExecContext(ctx, change); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		ended, _, _ := cp.snapshot()
		return ended["conn-1"] == "client_closed" || ended["conn-2"] == "client_closed"
	})
	_, statements, redacted := cp.snapshot()
	for _, want := range []string{"SELECT CURRENT_USER(), DATABASE()", "SELECT ? + 1", "SELECT SLEEP(20)",
		"KILL QUERY " + strconv.FormatUint(uint64(gwID), 10), changed,
		"SELECT ? + 1\n-- parameters: ?1 = 41",
		"SELECT CONCAT(?, ?, ?)\n-- parameters: ?1 = 'it''s', ?2 = 7, ?3 = 1.5",
		"SELECT CONCAT(?, ?, ?)\n-- parameters: ?1 = 'b', ?2 = -3, ?3 = NULL"} {
		found := false
		for _, s := range statements {
			found = found || s == want
		}
		if !found {
			t.Errorf("statement %q not reported: %q", want, statements)
		}
	}
	for _, s := range statements {
		if strings.Contains(s, "pass'") || strings.Contains(s, "pass''") {
			t.Errorf("password recorded in %q", s)
		}
	}
	if redacted != 1 {
		t.Errorf("redacted %d, want 1", redacted)
	}

	if plugin == pluginCaching {
		// ALTER USER emptied the server's cache: fill it again.
		dcfg := mysql.NewConfig()
		dcfg.User, dcfg.Passwd, dcfg.Net, dcfg.Addr, dcfg.TLSConfig = role, password, "tcp", acfg.Addr, "skip-verify"
		dc, _ := mysql.NewConnector(dcfg)
		direct := sql.OpenDB(dc)
		if err := direct.PingContext(ctx); err != nil {
			t.Fatalf("direct sign-in: %v", err)
		}
		_ = direct.Close()
	}

	// Command policies: a refused statement never reaches the server,
	// whether a query or prepared; the session goes on.
	cp.mu.Lock()
	cp.grant.CommandPolicies = []cmdpolicy.Rule{
		{ID: "p1", Name: "No drop", Version: 2, Priority: 10, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^drop\s+table\b`}, IgnoreCase: true},
		{ID: "p2", Name: "Schema", Version: 1, Priority: 20, Action: cmdpolicy.ActionAlert, Match: cmdpolicy.MatchContains, Patterns: []string{"information_schema"}, IgnoreCase: true},
	}
	cp.mu.Unlock()
	pdb := open("bob#app@db", "bdt_good", "skip-verify")
	pc, err := pdb.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.ExecContext(ctx, "CREATE TABLE keep (x int)"); err != nil {
		t.Fatal(err)
	}
	refusedBy := func(err error, msg string) bool {
		var me *mysql.MySQLError
		return errors.As(err, &me) && me.Number == erRefused && me.Message == msg
	}
	if _, err := pc.ExecContext(ctx, "/* x */ DROP  TABLE keep"); !refusedBy(err, `command refused by the BastionOS policy "No drop"`) {
		t.Fatalf("refused query: %v", err)
	}
	if _, err := pc.ExecContext(ctx, "drop table keep where ?", 1); !refusedBy(err, `command refused by the BastionOS policy "No drop"`) {
		t.Fatalf("refused prepared statement: %v", err)
	}
	// A statement over 16 MB is in several packets: refused unread.
	long := "SELECT '" + strings.Repeat("a", maxPayload+10) + "'"
	if _, err := admin.ExecContext(ctx, "SET GLOBAL max_allowed_packet = 67108864"); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.ExecContext(ctx, long); !refusedBy(err, msgTooLong) {
		t.Fatalf("long statement: %v", err)
	}
	// Blank first packet, the statement in the next one: refused too.
	blank := strings.Repeat(" ", maxPayload) + "DROP TABLE keep"
	if _, err := pc.ExecContext(ctx, blank); !refusedBy(err, msgTooLong) {
		t.Fatalf("long statement after blanks: %v", err)
	}
	if err := pc.QueryRowContext(ctx, "SELECT COUNT(*) FROM keep").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the table was dropped: %d %v", n, err)
	}
	if err := pc.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.schemata").Scan(&n); err != nil || n == 0 {
		t.Fatalf("alerted statement: %d %v", n, err)
	}
	// A statement that cannot be recorded never reaches the server, as a
	// query or prepared; the session goes on (ADR-0049).
	cp.mu.Lock()
	cp.recordDown = true
	cp.mu.Unlock()
	if _, err := pc.ExecContext(ctx, "INSERT INTO keep VALUES (1)"); !refusedBy(err, dbcore.NotRecorded) {
		t.Fatalf("unrecorded query: %v", err)
	}
	if _, err := pc.ExecContext(ctx, "INSERT INTO keep VALUES (?)", 1); !refusedBy(err, dbcore.NotRecorded) {
		t.Fatalf("unrecorded prepared statement: %v", err)
	}
	cp.mu.Lock()
	cp.recordDown = false
	cp.mu.Unlock()
	if err := pc.QueryRowContext(ctx, "SELECT COUNT(*) FROM keep").Scan(&n); err != nil || n != 0 {
		t.Fatalf("an unrecorded statement ran: %d rows, %v", n, err)
	}
	// Nor an execution of a statement prepared while records were kept.
	ins, err := pc.PrepareContext(ctx, "INSERT INTO keep VALUES (?)")
	if err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	cp.recordDown = true
	cp.mu.Unlock()
	if _, err := ins.ExecContext(ctx, 2); !refusedBy(err, dbcore.NotRecorded) {
		t.Fatalf("unrecorded execution: %v", err)
	}
	cp.mu.Lock()
	cp.recordDown = false
	cp.mu.Unlock()
	if _, err := ins.ExecContext(ctx, 3); err != nil {
		t.Fatalf("execution after records came back: %v", err)
	}
	if err := pc.QueryRowContext(ctx, "SELECT COUNT(*) FROM keep WHERE x = 2").Scan(&n); err != nil || n != 0 {
		t.Fatalf("an unrecorded execution ran: %d rows, %v", n, err)
	}
	_ = ins.Close()
	if _, err := pc.ExecContext(ctx, "DELETE FROM keep"); err != nil {
		t.Fatal(err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pdb.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return len(cp.policies) == 3
	})
	cp.mu.Lock()
	got := maps.Clone(cp.policies)
	cp.grant.CommandPolicies = []cmdpolicy.Rule{{ID: "bad", Name: "Bad", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{"("}}}
	cp.mu.Unlock()
	want := map[string]string{"/* x */ DROP  TABLE keep": "deny", "drop table keep where ?": "deny", "SELECT COUNT(*) FROM information_schema.schemata": "alert"}
	if !maps.Equal(got, want) {
		t.Fatalf("policies recorded: %v", got)
	}
	// A grant whose policies do not compile refuses the connection.
	bad := open("bob#app@db", "bdt_good", "skip-verify")
	if err := bad.PingContext(ctx); err == nil {
		t.Fatal("connection with unreadable policies accepted")
	}
	_ = bad.Close()
	cp.mu.Lock()
	cp.grant.CommandPolicies = nil
	cp.mu.Unlock()

	// Refusals: no TLS, a wrong token, a user name without a target, a policy.
	refused := func(user, token, tlsMode, text string) {
		t.Helper()
		err := open(user, token, tlsMode).PingContext(ctx)
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s/%s/%s: %v, want %q", user, token, tlsMode, err, text)
		}
	}
	refused("bob#app@db", "bdt_good", "false", "encrypted connection")
	refused("bob#app@db", "bdt_wrong", "skip-verify", "not valid for this user name")
	refused("bob", "bdt_good", "skip-verify", "Connect as <user>#<account>@<asset>")
	refused("bob#app@db", "bdt_denied", "skip-verify", "Access denied by BastionOS")

	// An administrator's termination ends an open session.
	last := open("bob#app@db", "bdt_good", "skip-verify")
	c, err := last.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	cp.terminate = true
	cp.mu.Unlock()
	waitFor(t, func() bool {
		ended, _, _ := cp.snapshot()
		for _, r := range ended {
			if r == dbcore.ReasonTerminated {
				return true
			}
		}
		return false
	})
	if _, err := c.ExecContext(ctx, "SELECT 1"); err == nil {
		t.Fatal("a terminated session still answers")
	}
	_ = c.Close()
}
