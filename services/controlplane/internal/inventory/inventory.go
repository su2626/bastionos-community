// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package inventory is the target inventory of the control plane
// (EP-INV-01, docs/features/INVENTORY.md): the node tree, assets, the
// protocols they are reached with, and the accounts used on them.
//
// Every function runs in a transaction scoped to one organization
// (store.DB.InOrg), so row-level security applies on top of the explicit
// org_id predicates. Callers are responsible for authorization; this
// package enforces data invariants and records an audit event in the same
// transaction as each change (ADR-0021). Errors are those of package iam
// (ErrNotFound, ErrConflict, ErrInvalid), so the API maps both alike.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// ErrNotEmpty is returned when deleting a node that still has child nodes
// or assets.
var ErrNotEmpty = errors.New("the node is not empty")

// Store is the inventory repository.
type Store struct {
	db *store.DB
	// Log receives what fails after a commit and does not fail the request
	// (destroying superseded secret versions); nil discards it.
	Log *slog.Logger
	// Admit, when set, is asked before an asset is added, in the
	// transaction that adds it: it returns ErrAssetLimit when the edition's
	// asset cap refuses additions (ADR-0098). It must use tx only, never
	// another connection of the pool. Changes to existing assets never
	// ask it.
	Admit func(ctx context.Context, tx pgx.Tx) error
}

// ErrAssetLimit is returned when the assets exceed the edition's cap for
// more than the grace period; only additions are refused.
var ErrAssetLimit = errors.New("asset limit reached")

// AdmitTx asks Admit in tx, the transaction that is about to add an asset.
func (s *Store) AdmitTx(ctx context.Context, tx pgx.Tx) error {
	if s == nil || s.Admit == nil {
		return nil
	}
	return s.Admit(ctx, tx)
}

func (s *Store) log(ctx context.Context, msg string, args ...any) {
	if s.Log != nil {
		s.Log.WarnContext(ctx, msg, args...)
	}
}

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db} }

const (
	defaultLimit = 50
	maxLimit     = 500
)

func limitOf(p iam.Page) int {
	switch {
	case p.Limit <= 0:
		return defaultLimit
	case p.Limit > maxLimit:
		return maxLimit
	}
	return p.Limit
}

// pageOf trims a result fetched with limit+1 rows and returns the cursor of
// the next page, if any.
func pageOf[T any](items []T, limit int, id func(T) uuid.UUID) ([]T, string) {
	if len(items) <= limit {
		return items, ""
	}
	items = items[:limit]
	return items, iam.EncodeCursor(id(items[len(items)-1]))
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

func now() time.Time { return time.Now().UTC() }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return iam.ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
}

// mapError converts PostgreSQL errors into repository errors, never
// quoting database messages, which can contain submitted values.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			return iam.ErrConflict
		case "23503": // foreign_key_violation: referenced row absent or in another organization
			return iam.ErrNotFound
		case "23514", "22001", "22P02": // check_violation, string too long, invalid text
			return iam.ErrInvalid
		}
		return fmt.Errorf("database error %s", pg.Code)
	}
	return err
}

// changed records an administrative change in tx.
func changed(ctx context.Context, tx pgx.Tx, org uuid.UUID, resource, action string, id uuid.UUID, extra map[string]any) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
		Target: map[string]string{resource + "_id": id.String()},
		Data:   audit.Change(resource, action, id, extra),
	})
}

// fieldNames lists, in a stable order, the fields of an update that are set.
func fieldNames(fields map[string]bool) []string {
	out := []string{}
	for _, k := range []string{"name", "parent_id", "address", "platform", "protocols", "node_id", "credential_type", "privileged", "description", "status", "tags", "zone_id", "ssh_host_key", "rdp_certificate", "sqlserver_certificate"} {
		if fields[k] {
			out = append(out, k)
		}
	}
	return out
}

func validStatus(s string) bool { return s == iam.StatusActive || s == iam.StatusDisabled }

func validDescription(s string) bool { return len([]rune(s)) <= 1000 }
