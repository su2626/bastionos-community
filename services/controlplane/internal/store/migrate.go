// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one forward-only schema change.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string // hex SHA-256 of SQL
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migrations returns the embedded migrations in version order. Versions
// must be contiguous from 1: a gap means a file was lost or misnamed.
func Migrations() ([]Migration, error) { return loadMigrations(migrationFS, "migrations") }

func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries { // ReadDir sorts by name
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration %q: name must match NNNN_snake_case.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		if v != len(out)+1 {
			return nil, fmt.Errorf("migration %q: expected version %04d", e.Name(), len(out)+1)
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out = append(out, Migration{Version: v, Name: m[2], SQL: string(b), Checksum: hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// migrationLockKey is the pg_advisory_lock key serializing migrators
// ("bastionos" as an int64, arbitrary but stable).
const migrationLockKey int64 = 0x62617374696f6e

// ErrSchemaTooNew is returned when the database was migrated by a newer
// BastionOS version than this binary.
var ErrSchemaTooNew = errors.New("database schema is newer than this binary")

// ErrChecksumMismatch is returned when an applied migration differs from
// the embedded one (edited after release, or a tampered database).
var ErrChecksumMismatch = errors.New("applied migration differs from this binary")

// MigrateResult reports what Migrate did.
type MigrateResult struct {
	From, To int
	Applied  []string
}

// Migrate applies pending migrations, each in its own transaction, while
// holding a session advisory lock so that concurrent migrators (several
// replicas or Helm hook retries) never interleave. It runs as the login
// user (the schema owner), not as bastionos_app.
func (db *DB) Migrate(ctx context.Context) (MigrateResult, error) {
	ms, err := Migrations()
	if err != nil {
		return MigrateResult{}, err
	}
	return db.migrate(ctx, coreLedger, ms)
}

// Ledgers of applied migrations: the core's, and an Enterprise build's
// (ADR-0098), which only adds to the core's schema.
const (
	coreLedger      = "schema_migrations"
	extensionLedger = "enterprise_schema_migrations"
)

// ExtensionMigrations reads a build's migrations, NNNN_name.sql at the root
// of fsys, contiguous from 1.
func ExtensionMigrations(fsys fs.FS) ([]Migration, error) {
	if fsys == nil {
		return nil, nil
	}
	return loadMigrations(fsys, ".")
}

// MigrateExtension applies a build's migrations after the core's: the
// core's schema must be current. They are recorded in their own ledger,
// so a Community binary never sees them as its own.
func (db *DB) MigrateExtension(ctx context.Context, fsys fs.FS) (MigrateResult, error) {
	ms, err := ExtensionMigrations(fsys)
	if err != nil || len(ms) == 0 {
		return MigrateResult{}, err
	}
	if err := db.RequireCurrent(ctx); err != nil {
		return MigrateResult{}, err
	}
	return db.migrate(ctx, extensionLedger, ms)
}

func (db *DB) migrate(ctx context.Context, ledger string, ms []Migration) (res MigrateResult, err error) {
	conn, err := db.pool.Acquire(ctx)
	if err != nil {
		return res, fmt.Errorf("acquire: %w", err)
	}
	defer conn.Release()
	if _, err = conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey); err != nil {
		return res, fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(uctx, "SELECT pg_advisory_unlock($1)", migrationLockKey)
	}()

	if _, err = conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS `+ledger+` (
		version    integer PRIMARY KEY,
		name       text NOT NULL,
		checksum   text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return res, fmt.Errorf("create %s: %w", ledger, err)
	}
	// The runtime checks the schema version at readiness; it may read the
	// ledger but never write it. Granted before migrating when the role
	// exists (it always does for an Enterprise ledger), so a failed
	// migration leaves the ledger readable, and again after, once migration
	// 0001 created it. Idempotent, so existing databases get it too.
	if err = grantLedger(ctx, conn.Conn(), ledger, true); err != nil {
		return res, err
	}
	applied, err := appliedMigrations(ctx, conn.Conn(), ledger)
	if err != nil {
		return res, err
	}
	res.From = len(applied)
	if err = verifyApplied(ledger, applied, ms); err != nil {
		return res, err
	}
	for _, m := range ms[len(applied):] {
		if err = applyOne(ctx, conn.Conn(), ledger, m); err != nil {
			return res, err
		}
		res.Applied = append(res.Applied, fmt.Sprintf("%04d_%s", m.Version, m.Name))
	}
	if err = grantLedger(ctx, conn.Conn(), ledger, false); err != nil {
		return res, err
	}
	res.To = len(ms)
	return res, nil
}

func grantLedger(ctx context.Context, conn *pgx.Conn, ledger string, ifRoleExists bool) error {
	if ifRoleExists {
		var exists bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", AppRole).Scan(&exists); err != nil {
			return fmt.Errorf("grant %s: %w", ledger, err)
		}
		if !exists {
			return nil
		}
	}
	if _, err := conn.Exec(ctx, "GRANT SELECT ON "+ledger+" TO "+AppRole); err != nil {
		return fmt.Errorf("grant %s: %w", ledger, err)
	}
	return nil
}

type appliedMigration struct {
	version  int
	checksum string
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func appliedMigrations(ctx context.Context, q querier, ledger string) ([]appliedMigration, error) {
	rows, err := q.Query(ctx, "SELECT version, checksum FROM "+ledger+" ORDER BY version") // #nosec G202 -- ledger is coreLedger or extensionLedger, constants
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ledger, err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (appliedMigration, error) {
		var a appliedMigration
		err := r.Scan(&a.version, &a.checksum)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ledger, err)
	}
	return out, nil
}

func verifyApplied(ledger string, applied []appliedMigration, ms []Migration) error {
	for i, a := range applied {
		if a.version != i+1 {
			return fmt.Errorf("%s: unexpected version %d at position %d", ledger, a.version, i+1)
		}
		if i >= len(ms) {
			return fmt.Errorf("%w: database at version %d, binary knows %d", ErrSchemaTooNew, len(applied), len(ms))
		}
		if a.checksum != ms[i].Checksum {
			return fmt.Errorf("%w: version %04d_%s", ErrChecksumMismatch, ms[i].Version, ms[i].Name)
		}
	}
	return nil
}

func applyOne(ctx context.Context, conn *pgx.Conn, ledger string, m Migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migration %04d: begin: %w", m.Version, err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, m.SQL); err != nil {
		return fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO "+ledger+" (version, name, checksum) VALUES ($1, $2, $3)", // #nosec G202 -- ledger is coreLedger or extensionLedger, constants
		m.Version, m.Name, m.Checksum); err != nil {
		return fmt.Errorf("migration %04d: record: %w", m.Version, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migration %04d: commit: %w", m.Version, err)
	}
	return nil
}

// SchemaStatus compares the database with the embedded migrations.
type SchemaStatus struct {
	Database int // applied migrations
	Binary   int // embedded migrations
}

// Status reads the applied version and verifies the checksums of the
// migrations both sides know. A database newer than the binary is not an
// error here: during a rolling update, old replicas keep serving while the
// new schema (expand-only changes) is in place.
func (db *DB) Status(ctx context.Context) (SchemaStatus, error) {
	ms, err := Migrations()
	if err != nil {
		return SchemaStatus{}, err
	}
	return db.status(ctx, coreLedger, ms)
}

// ExtensionStatus is Status for a build's migrations.
// Without a build's migrations (Community), the ledger is not read at all.
func (db *DB) ExtensionStatus(ctx context.Context, fsys fs.FS) (SchemaStatus, error) {
	if fsys == nil {
		return SchemaStatus{}, nil
	}
	ms, err := ExtensionMigrations(fsys)
	if err != nil {
		return SchemaStatus{}, err
	}
	return db.status(ctx, extensionLedger, ms)
}

func (db *DB) status(ctx context.Context, ledger string, ms []Migration) (SchemaStatus, error) {
	var exists bool
	if err := db.pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", ledger).Scan(&exists); err != nil {
		return SchemaStatus{}, fmt.Errorf("read schema state: %w", err)
	}
	st := SchemaStatus{Binary: len(ms)}
	if !exists {
		return st, nil
	}
	// Read as bastionos_app, like every runtime query: a dedicated runtime
	// login (NOINHERIT membership) has no privilege of its own.
	var applied []appliedMigration
	if err := db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		applied, err = appliedMigrations(ctx, tx, ledger)
		return err
	}); err != nil {
		return st, err
	}
	st.Database = len(applied)
	n := min(len(applied), len(ms))
	if err := verifyApplied(ledger, applied[:n], ms); err != nil {
		return st, err
	}
	return st, nil
}

// RequireCurrent fails when the database lacks migrations this binary needs.
func (db *DB) RequireCurrent(ctx context.Context) error {
	st, err := db.Status(ctx)
	if err != nil {
		return err
	}
	if st.Database < st.Binary {
		return fmt.Errorf("database schema at version %d, this binary needs %d: run \"controlplane migrate\"", st.Database, st.Binary)
	}
	return nil
}

// RequireExtensionCurrent fails when the database lacks a build's
// migrations.
func (db *DB) RequireExtensionCurrent(ctx context.Context, fsys fs.FS) error {
	st, err := db.ExtensionStatus(ctx, fsys)
	if err != nil {
		return err
	}
	if st.Database < st.Binary {
		return fmt.Errorf("enterprise schema at version %d, this binary needs %d: run \"controlplane migrate\"", st.Database, st.Binary)
	}
	return nil
}
