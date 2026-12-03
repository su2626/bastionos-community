// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package leases keeps the instance leases of a Community installation
// (ADR-0114): one instance of each service serves, the one holding its
// kind's lease.
package leases

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// KindControlPlane is the control plane's own lease.
const KindControlPlane = "controlplane"

// Store hands the leases out.
type Store struct{ db *store.DB }

// New returns the leases of db.
func New(db *store.DB) *Store { return &Store{db: db} }

// ErrInvalid is returned for a kind or holder that cannot be stored.
var ErrInvalid = errors.New("leases: invalid kind or holder")

func valid(kind, holder string) bool {
	return kind != "" && len(kind) <= 63 && holder != "" && len(holder) <= 300 &&
		!strings.ContainsFunc(holder, unicode.IsControl) &&
		!strings.ContainsFunc(kind, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' })
}

// Take takes kind's lease for holder, or renews it, for lease.TTL. It
// returns lease.ErrHeld while another holder's lease has not expired.
func (s *Store) Take(ctx context.Context, kind, holder string) error {
	if !valid(kind, holder) {
		return ErrInvalid
	}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var got string
		return tx.QueryRow(ctx, `INSERT INTO instance_leases (kind, holder, expires_at)
			VALUES ($1, $2, now() + make_interval(secs => $3))
			ON CONFLICT (kind) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
			WHERE instance_leases.holder = EXCLUDED.holder OR instance_leases.expires_at < now()
			RETURNING holder`, kind, holder, lease.TTL.Seconds()).Scan(&got)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return lease.ErrHeld
	}
	if err != nil {
		return fmt.Errorf("take lease: %w", err)
	}
	return nil
}

// Release gives up holder's lease of kind; nothing when another holds it.
func (s *Store) Release(ctx context.Context, kind, holder string) error {
	if !valid(kind, holder) {
		return ErrInvalid
	}
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM instance_leases WHERE kind = $1 AND holder = $2`, kind, holder)
		return err
	})
}
