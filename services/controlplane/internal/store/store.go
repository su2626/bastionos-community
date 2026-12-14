// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package store is the control plane's PostgreSQL access layer (ADR-0004,
// EP-PLAT-01).
//
// Every runtime transaction switches to the NOLOGIN role bastionos_app with
// SET LOCAL ROLE, so PostgreSQL row-level security applies even when the
// login user owns the tables. Tenant-scoped work goes through InOrg, which
// also sets bastionos.org_id for the transaction; tenant tables only expose
// rows of that organization. Work on global tables (the organization
// registry) goes through InSystem, where tenant tables expose no row.
package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

// AppRole is the database role runtime transactions run as.
const AppRole = "bastionos_app"

// Config holds the database settings.
//
//	BASTION_DATABASE_URL              postgres://user@host:5432/db?sslmode=verify-full (no password)
//	BASTION_DATABASE_PASSWORD_FILE    file holding the password (optional with client certificates)
//	BASTION_DATABASE_ALLOW_PLAINTEXT  true accepts sslmode=disable|allow|prefer|require (dev only)
//	BASTION_DATABASE_MAX_CONNS        pool size (default 10)
type Config struct {
	URL      string
	Password string
	MaxConns int
}

// LoadConfig reads the database settings. It returns nil when
// BASTION_DATABASE_URL is unset. Errors are reported through l.
func LoadConfig(l *config.Loader) *Config {
	raw := l.String("DATABASE_URL", "")
	if raw == "" {
		return nil
	}
	c := &Config{URL: raw, Password: l.Secret("DATABASE_PASSWORD"), MaxConns: l.Int("DATABASE_MAX_CONNS", 10)}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		l.Fail("BASTION_DATABASE_URL: must be a URL such as postgres://bastionos@db:5432/bastionos?sslmode=verify-full")
		return c
	}
	if _, set := u.User.Password(); set || u.Query().Has("password") {
		l.Fail("BASTION_DATABASE_URL: must not contain a password; use BASTION_DATABASE_PASSWORD_FILE")
	}
	switch mode := u.Query().Get("sslmode"); mode {
	case "verify-full", "verify-ca":
	case "", "disable", "allow", "prefer", "require":
		if !l.Bool("DATABASE_ALLOW_PLAINTEXT", false) {
			l.Fail("BASTION_DATABASE_URL: sslmode must be verify-full or verify-ca (got %q); BASTION_DATABASE_ALLOW_PLAINTEXT=true is for development only", mode)
		}
	default:
		l.Fail("BASTION_DATABASE_URL: unknown sslmode %q", mode)
	}
	if c.MaxConns < 1 || c.MaxConns > 1000 {
		l.Fail("BASTION_DATABASE_MAX_CONNS: must be between 1 and 1000")
	}
	return c
}

// Redacted returns the URL with credentials removed, safe for logs.
func (c *Config) Redacted() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return "invalid"
	}
	u.User = nil
	q := u.Query()
	q.Del("password")
	u.RawQuery = q.Encode()
	return u.String()
}

func (c *Config) pgxConfig() (*pgxpool.Config, error) {
	pc, err := pgxpool.ParseConfig(c.URL)
	if err != nil {
		// pgx errors may echo the connection string: keep the message generic.
		return nil, errors.New("invalid BASTION_DATABASE_URL")
	}
	if c.Password != "" {
		pc.ConnConfig.Password = c.Password
	}
	pc.MaxConns = int32(c.MaxConns) // #nosec G115 -- bounded by LoadConfig
	pc.ConnConfig.RuntimeParams["application_name"] = "bastionos-controlplane"
	return pc, nil
}

// AcquireTimeout is the longest a transaction waits for a connection of
// the pool.
const AcquireTimeout = 30 * time.Second

// DB is a connection pool with tenant-aware transaction helpers.
type DB struct {
	pool *pgxpool.Pool
	// vault bounds the transactions that stay open across a call to the
	// secret store (VaultSlot).
	vault chan struct{}
}

// VaultTimeout bounds one call to the secret store made while serving a
// request: a slow OpenBao fails that request instead of queueing it.
const VaultTimeout = 5 * time.Second

// vaultSlots is how many transactions may wait on the secret store at
// once: half the pool, so they can never take all of it (a pool of one
// connection has nothing to spare).
func vaultSlots(maxConns int) int { return max(1, maxConns/2) }

// VaultSlot waits for one of the slots of the transactions that write to
// the secret store while they hold a row lock. Take it before the
// transaction begins and call release when it has ended.
func (db *DB) VaultSlot(ctx context.Context) (release func(), err error) {
	if db.vault == nil {
		return func() {}, nil
	}
	select {
	case db.vault <- struct{}{}:
		return func() { <-db.vault }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Open creates the pool. It does not wait for the database to be reachable.
func Open(ctx context.Context, c *Config) (*DB, error) {
	pc, err := c.pgxConfig()
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	return &DB{pool: pool, vault: make(chan struct{}, vaultSlots(int(pc.MaxConns)))}, nil
}

// Close releases every connection.
func (db *DB) Close() { db.pool.Close() }

// Ping verifies that a connection can be acquired and used.
func (db *DB) Ping(ctx context.Context) error { return db.pool.Ping(ctx) }

// SystemOrgID is the organization holding installation-wide administrators,
// created by migration 0001.
var SystemOrgID = uuid.MustParse("00000000-0000-0000-0000-000000000001")

// ErrNoOrg is returned when a tenant transaction is requested without an
// organization.
var ErrNoOrg = errors.New("store: organization scope required")

// InOrg runs fn in a transaction scoped to org: tenant tables only expose
// and accept rows whose org_id is org. The transaction is committed when fn
// returns nil and rolled back otherwise.
func (db *DB) InOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return ErrNoOrg
	}
	return db.inTx(ctx, org.String(), fn)
}

// InSystem runs fn in a transaction with no organization scope, for global
// tables such as the organization registry. Tenant tables expose no row.
func (db *DB) InSystem(ctx context.Context, fn func(pgx.Tx) error) error {
	return db.inTx(ctx, "", fn)
}

// InOrgAsOwner runs fn in a transaction scoped to org, as the login role
// itself rather than bastionos_app: for the steps the application role
// may not take, such as audit retention (ADR-0063), which needs the login
// to own the schema.
func (db *DB) InOrgAsOwner(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return ErrNoOrg
	}
	return db.tx(ctx, false, org.String(), fn)
}

// InSystemAsOwner runs fn in a transaction with no organization scope, as
// the login role itself: for retention steps on global tables that the
// application role may not delete from, such as console sessions. fn may
// set the scope (bastionos.org_id, transaction-local) to read tenant
// tables one organization at a time.
func (db *DB) InSystemAsOwner(ctx context.Context, fn func(pgx.Tx) error) error {
	return db.tx(ctx, false, "", fn)
}

func (db *DB) inTx(ctx context.Context, org string, fn func(pgx.Tx) error) error {
	return db.tx(ctx, true, org, fn)
}

func (db *DB) tx(ctx context.Context, asApp bool, org string, fn func(pgx.Tx) error) (err error) {
	// A bounded wait for a connection: when the pool is exhausted, requests
	// fail instead of queueing without end behind whatever holds it.
	actx, cancel := context.WithTimeout(ctx, AcquireTimeout)
	conn, err := db.pool.Acquire(actx)
	cancel()
	if err != nil {
		return fmt.Errorf("begin: acquire connection: %w", err)
	}
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	// Unconditional, so a panicking fn also releases the connection and its
	// locks. After a successful commit, Rollback is a no-op.
	defer func() {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(rbCtx)
	}()
	if asApp {
		if _, err = tx.Exec(ctx, "SET LOCAL ROLE "+AppRole); err != nil {
			return fmt.Errorf("set role: %w", err)
		}
	}
	if _, err = tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", org); err != nil {
		return fmt.Errorf("set org scope: %w", err)
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}
