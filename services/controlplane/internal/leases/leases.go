// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package leases keeps the instance leases (ADR-0114, ADR-0143): in
// Community, one instance of each service serves, the one holding its
// kind's lease; in Enterprise, the license says whether one serves and the
// others wait on standby (Standard) or every instance serves (Ultimate).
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
//
// Nodes (ADR-0143): while the control plane's lease names a node, a
// gateway's lease goes only to a holder on that node, and is taken at once
// from a holder on another one. The services of one machine are then
// active or on standby together, which a virtual IP that follows the
// active control plane needs.
func (s *Store) Take(ctx context.Context, kind, holder string) error {
	if !valid(kind, holder) {
		return ErrInvalid
	}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		active := ""
		if kind != KindControlPlane {
			var cp string
			err := tx.QueryRow(ctx, `SELECT holder FROM instance_leases
				WHERE kind = $1 AND expires_at >= now()`, KindControlPlane).Scan(&cp)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			active = lease.NodeOf(cp)
			if active != "" && lease.NodeOf(holder) != active {
				return pgx.ErrNoRows // on the standby node
			}
		}
		var got string
		return tx.QueryRow(ctx, `INSERT INTO instance_leases (kind, holder, expires_at)
			VALUES ($1, $2, now() + make_interval(secs => $3))
			ON CONFLICT (kind) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
			WHERE instance_leases.holder = EXCLUDED.holder OR instance_leases.expires_at < now()
				OR ($4 <> '' AND split_part(instance_leases.holder, '#', 1) <> $4)
			RETURNING holder`, kind, holder, lease.TTL.Seconds(), active).Scan(&got)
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

// Mode is how many instances of each service serve (ADR-0143).
type Mode int

const (
	// ModeSingle serves one; another waits for its lease at most two minutes,
	// then fails. Community, Enterprise Basic, and an Enterprise license
	// that lapsed: high availability runs on the active node only
	// (ADR-0098 §6).
	ModeSingle Mode = iota
	// ModeStandby keeps one active; the others wait on standby, without
	// limit, and one takes over when it stops (Enterprise Standard,
	// active/passive).
	ModeStandby
	// ModeEvery lets every instance serve (Enterprise Ultimate,
	// active/active).
	ModeEvery
)

// Policy hands the leases out as the installation's mode says.
type Policy struct {
	Store *Store
	// Mode is the installation's mode now; nil is ModeSingle.
	Mode func(ctx context.Context) (Mode, error)
}

// Take takes or renews kind's lease for holder: nil at once in
// ModeEvery, lease.ErrStandby instead of lease.ErrHeld in ModeStandby.
func (p Policy) Take(ctx context.Context, kind, holder string) error {
	if !valid(kind, holder) {
		return ErrInvalid
	}
	m := ModeSingle
	if p.Mode != nil {
		var err error
		if m, err = p.Mode(ctx); err != nil {
			return fmt.Errorf("instance lease mode: %w", err)
		}
	}
	if m == ModeEvery {
		return nil
	}
	err := p.Store.Take(ctx, kind, holder)
	if m == ModeStandby && errors.Is(err, lease.ErrHeld) {
		return lease.ErrStandby
	}
	return err
}

// Release gives up holder's lease of kind.
func (p Policy) Release(ctx context.Context, kind, holder string) error {
	return p.Store.Release(ctx, kind, holder)
}
