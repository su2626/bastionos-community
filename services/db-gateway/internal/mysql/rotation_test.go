// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

func TestChangeStatement(t *testing.T) {
	cases := map[string]string{
		"8.4.3":                 "ALTER USER CURRENT_USER() IDENTIFIED BY 'n' REPLACE 'c'",
		"8.0.13":                "ALTER USER CURRENT_USER() IDENTIFIED BY 'n' REPLACE 'c'",
		"8.0.12":                "ALTER USER CURRENT_USER() IDENTIFIED BY 'n'",
		"5.7.44-log":            "ALTER USER CURRENT_USER() IDENTIFIED BY 'n'",
		"5.5.5-11.4.4-MariaDB":  "SET PASSWORD = PASSWORD('n')",
		"5.5.5-10.6.20-MariaDB": "SET PASSWORD = PASSWORD('n')",
	}
	for v, want := range cases {
		if got, err := changeStatement(v, "c", "n"); err != nil || got != want {
			t.Errorf("%s: %q %v", v, got, err)
		}
	}
	for _, bad := range [][3]string{{"8.4.3", "c", "n'; DROP"}, {"8.4.3", `c\`, "n"}, {"25.8.1.1-ClickHouse", "c", "n"}} {
		if _, err := changeStatement(bad[0], bad[1], bad[2]); !errors.Is(err, dbcore.ErrRotationRefused) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// TestRotationAgainstMySQL changes an account's own password on real
// servers (ADR-0139): MariaDB 11.4 with mysql_native_password; MySQL 8.4,
// whose caching_sha2_password needs verified TLS once its cache is
// emptied, is refused before anything changes without it.
func TestRotationAgainstMySQL(t *testing.T) {
	ran := false
	for _, env := range []string{"BASTION_TEST_MYSQL_URL", "BASTION_TEST_MARIADB_URL"} {
		dsn := os.Getenv(env)
		if dsn == "" {
			continue
		}
		ran = true
		t.Run(env, func(t *testing.T) { rotationAgainst(t, dsn) })
	}
	if !ran {
		t.Skip("BASTION_TEST_MYSQL_URL and BASTION_TEST_MARIADB_URL not set")
	}
}

func rotationAgainst(t *testing.T, dsn string) {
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
	user := fmt.Sprintf("rot%d", time.Now().UnixNano()%1_000_000_000)
	const current, next = "first-Pass.1234567", "N3w:pass_word-890123AB"
	if _, err := admin.ExecContext(ctx, "CREATE USER '"+user+"'@'%' IDENTIFIED BY '"+current+"'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP USER '"+user+"'@'%'") })
	host, portText, _ := net.SplitHostPort(acfg.Addr)
	port, _ := strconv.Atoi(portText)
	g := dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: user, CredentialType: "password"}
	eng := (&Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Rotation()

	var plugin string
	if err := admin.QueryRowContext(ctx, "SELECT plugin FROM mysql.user WHERE user = ?", user).Scan(&plugin); err != nil {
		t.Fatal(err)
	}
	if plugin == pluginCaching {
		// Its cache empty, the server asks for the password itself.
		if err := eng.Change(ctx, g, current, next); !errors.Is(err, dbcore.ErrRotationNeedsVerifiedTLS) {
			t.Fatalf("caching_sha2, empty cache: %v", err)
		}
		// Filled by a client over TLS, the account signs in, but the
		// change would empty it again: refused before anything changes.
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.TLSConfig = user, current, "tcp", acfg.Addr, "skip-verify"
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := sql.OpenDB(c).PingContext(ctx); err != nil {
			t.Fatal(err)
		}
		if err := eng.Change(ctx, g, current, next); !errors.Is(err, dbcore.ErrRotationNeedsVerifiedTLS) {
			t.Fatalf("caching_sha2 without verified TLS: %v", err)
		}
		if err := eng.SignIn(ctx, g, current); err != nil {
			t.Fatalf("the current password changed: %v", err)
		}
		return
	}
	// Without verified TLS, nothing is sent.
	if err := eng.Change(ctx, g, current, next); !errors.Is(err, dbcore.ErrRotationNeedsVerifiedTLS) {
		t.Fatalf("unverified link: %v", err)
	}
	rotateUnverified = true
	t.Cleanup(func() { rotateUnverified = false })
	if err := eng.Change(ctx, g, "wrong", next); !errors.Is(err, dbcore.ErrRotationSignIn) {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := eng.Change(ctx, g, current, next); err != nil {
		t.Fatal(err)
	}
	if err := eng.SignIn(ctx, g, next); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := eng.SignIn(ctx, g, current); !errors.Is(err, dbcore.ErrRotationSignIn) {
		t.Fatalf("old password: %v", err)
	}
}
