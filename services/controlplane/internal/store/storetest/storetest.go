// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package storetest provides throwaway, migrated PostgreSQL databases for
// the integration tests of packages built on store.
//
// Tests run when BASTION_TEST_DATABASE_URL points to a server where the
// user may create databases (CI uses a postgres:17 service container), e.g.
//
//	BASTION_TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable'
//
// and are skipped otherwise.
package storetest

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Migrated creates a dedicated database, applies every migration and
// returns a store opened on it. The database is dropped when the test ends.
func Migrated(t testing.TB) *store.DB {
	t.Helper()
	return MigratedConns(t, 8)
}

// MigratedConns is Migrated with a pool of at most maxConns connections,
// to test code that must not hold two connections at once.
func MigratedConns(t testing.TB, maxConns int) *store.DB {
	t.Helper()
	db, _ := migrated(t, maxConns)
	return db
}

// MigratedOwner is Migrated plus a connection as the database owner, which
// bypasses the application role's grants: tests use it to tamper with
// data the application cannot change.
func MigratedOwner(t testing.TB) (*store.DB, *pgx.Conn) {
	t.Helper()
	db, url := migrated(t, 8)
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return db, conn
}

// migrateLockKey serializes test migrations across packages ("bastmigr").
const migrateLockKey int64 = 0x626173746d696772

func migrated(t testing.TB, maxConns int) (*store.DB, string) {
	t.Helper()
	admin := os.Getenv("BASTION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("BASTION_TEST_DATABASE_URL not set")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := "bastionos_test_" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = conn.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = conn.Close(ctx)
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatalf("parse BASTION_TEST_DATABASE_URL: %v", err)
	}
	u.Path = "/" + name
	pw, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	db, err := store.Open(ctx, &store.Config{URL: u.String(), Password: pw, MaxConns: maxConns})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	// The migrator's advisory lock is per database, but migration 0001
	// creates cluster-wide roles: test packages migrating their own
	// databases in parallel would race on CREATE ROLE. Serialize them on a
	// lock held by the admin connection (advisory locks are per database,
	// and every test shares the admin one).
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrateLockKey); err != nil {
		t.Fatalf("lock migrations: %v", err)
	}
	_, err = db.Migrate(ctx)
	if _, uerr := conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", migrateLockKey); uerr != nil && err == nil {
		err = uerr
	}
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	u.User = url.UserPassword(u.User.Username(), pw)
	return db, u.String()
}
