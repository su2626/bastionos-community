// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// ClickHouse through its MySQL interface (port 9004): the gateway signs in
// with mysql_native_password (a user with a double SHA-1 password) and
// relays queries, recorded as for MySQL. BASTION_TEST_CLICKHOUSE_URL is
// user:password@host:port of such a user.
func TestGatewayAgainstClickHouse(t *testing.T) {
	raw := os.Getenv("BASTION_TEST_CLICKHOUSE_URL")
	if raw == "" {
		t.Skip("BASTION_TEST_CLICKHOUSE_URL not set")
	}
	creds, addr, ok := strings.Cut(raw, "@")
	user, password, ok2 := strings.Cut(creds, ":")
	if !ok || !ok2 {
		t.Fatal("BASTION_TEST_CLICKHOUSE_URL is user:password@host:port")
	}
	ctx := t.Context()
	host, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	cp := &fakeCP{ended: map[string]string{}, refuse: map[string]string{},
		grant: dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: user, CredentialType: "password",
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
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.TLSConfig = "bob#app@db", "bdt_good", "tcp", ln.Addr().String(), "skip-verify"
	// ClickHouse's MySQL interface has no server-side prepared statements
	// for every type: clients interpolate, as DBeaver's MySQL driver can.
	cfg.InterpolateParams = true
	c, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := sql.OpenDB(c)
	t.Cleanup(func() { _ = client.Close() })
	var who, version string
	if err := client.QueryRowContext(ctx, "SELECT currentUser(), version()").Scan(&who, &version); err != nil || who != user {
		t.Fatalf("currentUser %q %q %v", who, version, err)
	}
	var n int
	if err := client.QueryRowContext(ctx, "SELECT ? + 1", 41).Scan(&n); err != nil || n != 42 {
		t.Fatalf("interpolated parameter %d %v", n, err)
	}
	table := "gw_" + strconv.FormatInt(time.Now().UnixNano()%1_000_000_000, 10)
	for _, q := range []string{"CREATE TABLE " + table + " (id UInt32, name String) ENGINE = Memory",
		"INSERT INTO " + table + " VALUES (1, 'a'), (2, 'b')"} {
		if _, err := client.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { _, _ = client.ExecContext(context.Background(), "DROP TABLE "+table) })
	var rows int
	if err := client.QueryRowContext(ctx, "SELECT count() FROM "+table).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("rows %d %v", rows, err)
	}
	_, statements, _ := cp.snapshot()
	joined := strings.Join(statements, "|")
	for _, want := range []string{"SELECT currentUser(), version()", "SELECT 41 + 1", "INSERT INTO " + table} {
		if !strings.Contains(joined, want) {
			t.Errorf("statement %q not reported: %q", want, statements)
		}
	}
}
