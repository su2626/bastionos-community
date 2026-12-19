// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// TestRotationAgainstPostgreSQL changes a role's own password on a real
// server (ADR-0139): stored as a SCRAM verifier, the new one signs in, the
// old one no longer does, and a wrong current password changes nothing.
func TestRotationAgainstPostgreSQL(t *testing.T) {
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
	role := fmt.Sprintf("rot_test_%d", time.Now().UnixNano())
	const current, next = "first-Pass.1234567", "N3w:pass_word-890123AB"
	if _, err := ac.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, current)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ac.Exec(context.Background(), "DROP ROLE IF EXISTS "+role) })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	g := Grant{OrgID: "org", AssetName: "pg", Address: host, Port: p, Username: role, CredentialType: "password"}
	eng := (&Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Rotation()
	// A server that trusts every password (as in CI) cannot tell them
	// apart: only the change and what is stored are checked there.
	var trust bool
	if err := ac.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_hba_file_rules WHERE auth_method = 'trust' AND type <> 'local')").Scan(&trust); err != nil {
		t.Fatal(err)
	}
	if !trust {
		if err := eng.Change(ctx, g, "wrong", next); !errors.Is(err, dbcore.ErrRotationSignIn) {
			t.Fatalf("wrong current password: %v", err)
		}
	}
	if err := eng.Change(ctx, g, current, next); err != nil {
		t.Fatal(err)
	}
	if err := eng.SignIn(ctx, g, next); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := eng.SignIn(ctx, g, current); !trust && !errors.Is(err, dbcore.ErrRotationSignIn) {
		t.Fatalf("old password: %v", err)
	}
	var stored string
	if err := ac.QueryRow(ctx, "SELECT rolpassword FROM pg_authid WHERE rolname = $1", role).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "SCRAM-SHA-256$4096:") || strings.Contains(stored, next) {
		t.Fatalf("stored %q", stored)
	}
	// A server it cannot reach: nothing was sent.
	g.Port = 1
	if err := eng.Change(ctx, g, next, current); !errors.Is(err, dbcore.ErrRotationUnreachable) {
		t.Fatalf("unreachable: %v", err)
	}
}
