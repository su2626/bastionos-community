// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package panicmode

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Installation settings (ADR-0047).

// Audit schemas of the settings and of OpenBao.
const (
	SettingsChanged = "bastionos.audit.installation.settings_changed/v1"
	// OpenBaoUnseal records an unseal key sent to OpenBao from the
	// console, never the key.
	OpenBaoUnseal = "bastionos.audit.panic.openbao_unseal/v1"
)

// Bounds of the gateway loss limit, in seconds (0 never ends a connection).
const (
	MinLossLimit = 30
	MaxLossLimit = 86400
)

// ErrInvalidSettings is a settings value out of bounds.
var ErrInvalidSettings = errors.New("invalid settings")

// Settings are the installation settings.
type Settings struct {
	// GatewayLossLimit is the loss limit sent to the gateways, in seconds;
	// nil leaves each gateway's own BASTION_*_CONTROLPLANE_LOSS_LIMIT.
	GatewayLossLimit *int
	// OpenBaoSealAllowed offers "freeze BastionOS and OpenBao".
	OpenBaoSealAllowed bool
	UpdatedAt          *time.Time
	UpdatedByName      string
}

// Valid reports whether the values are within bounds.
func (s Settings) Valid() bool {
	if s.GatewayLossLimit == nil {
		return true
	}
	v := *s.GatewayLossLimit
	return v == 0 || (v >= MinLossLimit && v <= MaxLossLimit)
}

// SeedsInOpenBao counts the authenticator apps whose seed only OpenBao can
// open (sealed by Transit, BASTION_MFA_SEAL=openbao now or before). While
// any is left, sealing OpenBao would leave those users unable to sign in,
// possibly every holder able to unseal or lift (ADR-0047).
func (s *Store) SeedsInOpenBao(ctx context.Context) (int, error) {
	var n int
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		n, err = seedsInOpenBaoTx(ctx, tx)
		return err
	})
	return n, err
}

func seedsInOpenBaoTx(ctx context.Context, tx pgx.Tx) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM user_totp WHERE seed_ciphertext LIKE 'vault:%'`).Scan(&n)
	return n, err
}

// SeedsInOpenBaoError refuses sealing while authenticator apps depend on
// OpenBao.
type SeedsInOpenBaoError struct{ N int }

func (e *SeedsInOpenBaoError) Error() string { return "authenticator apps kept in OpenBao" }

// Is makes errors.Is(err, ErrSealNotAllowed) hold.
func (e *SeedsInOpenBaoError) Is(target error) bool { return target == ErrSealNotAllowed }

// Settings returns the installation settings.
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = settingsTx(ctx, tx)
		return err
	})
	return out, err
}

func settingsTx(ctx context.Context, tx pgx.Tx) (Settings, error) {
	var out Settings
	var by *string
	err := tx.QueryRow(ctx, `SELECT s.gateway_loss_limit_seconds, s.openbao_seal_allowed, s.updated_at, u.username
		FROM installation_settings s LEFT JOIN users u ON u.id = s.updated_by`).Scan(&out.GatewayLossLimit, &out.OpenBaoSealAllowed, &out.UpdatedAt, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, nil
	}
	if by != nil {
		out.UpdatedByName = *by
	}
	return out, err
}

// SetSettings changes the installation settings. It is refused while the
// installation is frozen.
func (s *Store) SetSettings(ctx context.Context, next Settings, by Actor, proof Proof) (Settings, error) {
	if !next.Valid() {
		return Settings{}, ErrInvalidSettings
	}
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		frozen, err := activeInstallation(ctx, tx, false)
		if err != nil {
			return err
		}
		if frozen != nil {
			return ErrInstallationFrozen
		}
		prev, err := settingsTx(ctx, tx)
		if err != nil {
			return err
		}
		if next.OpenBaoSealAllowed {
			n, err := seedsInOpenBaoTx(ctx, tx)
			if err != nil {
				return err
			}
			if n > 0 {
				return &SeedsInOpenBaoError{N: n}
			}
		}
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE installation_settings SET gateway_loss_limit_seconds = $1, openbao_seal_allowed = $2,
			updated_by = $3, updated_at = $4`, next.GatewayLossLimit, next.OpenBaoSealAllowed, by.id(), now); err != nil {
			return err
		}
		actor := by.audit()
		data := map[string]any{"second_factor": secondFactor(by)}
		changed := false
		if !sameLimit(prev.GatewayLossLimit, next.GatewayLossLimit) {
			data["gateway_loss_limit_seconds"] = map[string]any{"from": prev.GatewayLossLimit, "to": next.GatewayLossLimit}
			changed = true
		}
		if prev.OpenBaoSealAllowed != next.OpenBaoSealAllowed {
			data["openbao_seal_allowed"] = map[string]any{"from": prev.OpenBaoSealAllowed, "to": next.OpenBaoSealAllowed}
			changed = true
		}
		if changed {
			if err := audit.Append(ctx, tx, audit.Event{Schema: SettingsChanged, Org: store.SystemOrgID, Actor: &actor,
				Target: map[string]string{"settings": "installation"}, Outcome: audit.Success, Data: data}); err != nil {
				return err
			}
		}
		out, err = settingsTx(ctx, tx)
		return err
	})
	if err != nil {
		return Settings{}, mapError(err)
	}
	s.lossMu.Lock()
	s.lossAt = time.Time{}
	s.lossMu.Unlock()
	return out, nil
}

func sameLimit(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// lossCache is how long GatewayLossLimit keeps a value: the heartbeats of
// every open connection ask for it.
const lossCache = 10 * time.Second

type lossState struct {
	lossMu    sync.Mutex
	lossAt    time.Time
	lossValue *int
}

// GatewayLossLimit returns the loss limit to send to the gateways with
// each heartbeat answer, nil when none is set. A value read in the last
// few seconds is reused.
func (s *Store) GatewayLossLimit(ctx context.Context) (*int, error) {
	s.lossMu.Lock()
	defer s.lossMu.Unlock()
	if !s.lossAt.IsZero() && time.Since(s.lossAt) < lossCache {
		return s.lossValue, nil
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	s.lossAt, s.lossValue = time.Now(), st.GatewayLossLimit
	return s.lossValue, nil
}

// UnsealAttempt is an unseal key sent to OpenBao from the console.
type UnsealAttempt struct {
	// Error is why OpenBao did not take the key, empty when it did.
	Error string
	// Sealed, Progress and Threshold are what OpenBao reported after it.
	Sealed              bool
	Progress, Threshold int
}

// RecordUnseal audits an unseal attempt, without the key.
func (s *Store) RecordUnseal(ctx context.Context, by Actor, a UnsealAttempt) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		actor := by.audit()
		outcome := audit.Success
		data := map[string]any{"sealed": a.Sealed, "progress": a.Progress, "threshold": a.Threshold}
		if a.Error != "" {
			outcome = audit.Failure
			data["error"] = a.Error
		}
		return audit.Append(ctx, tx, audit.Event{Schema: OpenBaoUnseal, Org: store.SystemOrgID, Actor: &actor,
			Target: map[string]string{"service": "openbao"}, Outcome: outcome, Data: data})
	})
}
