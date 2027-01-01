// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package panicmode is panic mode (ADR-0027, ADR-0046): targeted freezes
// of an organization, a member or an asset, and the full freeze of the
// installation, lifted by a quorum of key holders.
//
// A freeze takes effect through two checks: the access decision refuses
// every connection in scope (package connect calls FrozenTx), and the
// heartbeat of every open connection in scope answers "terminate". Open
// connections are also marked for termination when the freeze is
// triggered, and console sessions in scope are revoked.
package panicmode

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Audit schemas.
const (
	Frozen         = "bastionos.audit.panic.frozen/v1"
	FreezeApplied  = "bastionos.audit.panic.freeze_applied/v1"
	Lifted         = "bastionos.audit.panic.lifted/v1"
	KeyPresented   = "bastionos.audit.panic.key_presented/v1"
	KeyGenerated   = "bastionos.audit.panic.key_generated/v1"
	QuorumChanged  = "bastionos.audit.panic.quorum_changed/v1"
	QuorumProposed = "bastionos.audit.panic.quorum_proposed/v1"
	// sessionTerminated is connect.SessionTerminated (not imported: connect
	// imports this package).
	sessionTerminated = "bastionos.audit.session.terminated/v1"
)

// Refusal reasons of a connection in a frozen scope. A freeze of the
// asset alone is told to the user (the asset is suspect, not them); a
// freeze of the user, the organization or the installation is not, so a
// suspect account is not warned that it was spotted.
const (
	ReasonFrozen      = "frozen"
	ReasonAssetFrozen = "asset_frozen"
)

// Scope is what a freeze covers.
type Scope string

// Scopes.
const (
	ScopeInstallation Scope = "installation"
	ScopeOrganization Scope = "organization"
	ScopeUser         Scope = "user"
	ScopeAsset        Scope = "asset"
)

// MaxReason bounds the reason given to freeze or lift.
const MaxReason = 500

// Errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrInvalid       = errors.New("invalid request")
	ErrInvalidReason = errors.New("invalid reason")
	// ErrAlreadyFrozen: the installation is already frozen, or an active
	// freeze already covers the same target.
	ErrAlreadyFrozen = errors.New("already frozen")
	// ErrInstallationFrozen: the change is refused while the installation
	// is frozen.
	ErrInstallationFrozen = errors.New("installation frozen")
	// ErrLifted: the freeze was already lifted.
	ErrLifted = errors.New("freeze already lifted")
	// ErrSealNotAllowed: sealing OpenBao is off in the installation
	// settings (ADR-0047).
	ErrSealNotAllowed = errors.New("sealing OpenBao is not allowed")
)

// Sealer seals OpenBao during a full freeze (ADR-0047).
type Sealer func(ctx context.Context) error

// Freeze is a freeze, active or lifted.
type Freeze struct {
	ID        uuid.UUID
	Org       uuid.UUID // uuid.Nil for the full freeze
	Scope     Scope
	User      uuid.UUID // ScopeUser
	Asset     uuid.UUID // ScopeAsset
	Reason    string
	CreatedBy *uuid.UUID // nil for the break-glass command
	CreatedAt time.Time
	LiftedAt  *time.Time
	LiftedBy  *uuid.UUID
	// LiftMethod is how a full freeze was lifted: quorum or break_glass.
	LiftMethod string
	LiftReason string
	// Names, for display: empty when unknown.
	Username, AssetName, CreatedByName, LiftedByName string
	// Terminated is the number of open connections marked for termination
	// when the freeze was triggered; set only by the freezing call.
	Terminated int
	// SessionsRevoked is the number of console sessions revoked then.
	SessionsRevoked int
	// OpenBao is what the full freeze did to OpenBao, set only by the
	// freezing call: "" (kept), "sealed", or "seal_failed" with
	// OpenBaoError.
	OpenBao, OpenBaoError string
}

// Active reports whether the freeze is not lifted.
func (f Freeze) Active() bool { return f.LiftedAt == nil }

// Actor is who triggers or lifts: a user signed in, or the break-glass
// command (zero User).
type Actor struct {
	User     uuid.UUID
	Username string
	// Session is the actor's own console session: it is not revoked by
	// the freeze they trigger.
	Session uuid.UUID
	// SecondFactor is how the actor proved it again: "totp", "radius", or "none"
	// when they have no authenticator app (triggering only).
	SecondFactor string
}

func (a Actor) audit() audit.Actor {
	if a.User == uuid.Nil {
		return audit.Actor{Type: audit.ActorSystem, Display: "controlplane admin panic (break-glass)"}
	}
	return audit.UserActor(a.User, a.Username)
}

func (a Actor) id() *uuid.UUID {
	if a.User == uuid.Nil {
		return nil
	}
	u := a.User
	return &u
}

// Proof is a second factor checked but not yet recorded as used (an
// mfa.Proof); it is committed in the transaction of the action.
type Proof interface {
	Commit(ctx context.Context, tx pgx.Tx) error
}

// Store manages freezes and the lift quorum.
type Store struct {
	db  *store.DB
	now func() time.Time
	lossState
}

// New returns the store on db.
func New(db *store.DB) *Store { return &Store{db: db, now: time.Now} }

// SetNow replaces the clock, for tests.
func (s *Store) SetNow(now func() time.Time) { s.now = now }

// ValidReason reports whether r is acceptable: 1 to MaxReason characters,
// no control character.
func ValidReason(r string) bool {
	r = strings.TrimSpace(r)
	if r == "" || !utf8.ValidString(r) || utf8.RuneCountInString(r) > MaxReason {
		return false
	}
	return strings.IndexFunc(r, unicode.IsControl) < 0
}

// frozenSQL is true when the installation is frozen, or a freeze of org
// covers user ($2) or asset ($3). Either may be uuid.Nil.
const frozenSQL = `SELECT EXISTS (SELECT 1 FROM panic_installation_freezes WHERE lifted_at IS NULL)
	OR EXISTS (SELECT 1 FROM panic_freezes WHERE org_id = $1 AND lifted_at IS NULL
		AND (scope = 'organization' OR (scope = 'user' AND user_id = $2) OR (scope = 'asset' AND asset_id = $3)))`

// FrozenTx reports whether a connection of user to asset in org is
// frozen, in a transaction scoped to org.
func FrozenTx(ctx context.Context, tx pgx.Tx, org, user, asset uuid.UUID) (bool, error) {
	var frozen bool
	err := tx.QueryRow(ctx, frozenSQL, org, user, asset).Scan(&frozen)
	return frozen, err
}

// freezeReasonSQL is frozenSQL split in two: frozen by anything but the
// asset, and frozen by the asset.
const freezeReasonSQL = `SELECT EXISTS (SELECT 1 FROM panic_installation_freezes WHERE lifted_at IS NULL)
	OR EXISTS (SELECT 1 FROM panic_freezes WHERE org_id = $1 AND lifted_at IS NULL
		AND (scope = 'organization' OR (scope = 'user' AND user_id = $2))),
	EXISTS (SELECT 1 FROM panic_freezes WHERE org_id = $1 AND lifted_at IS NULL AND scope = 'asset' AND asset_id = $3)`

// FreezeReasonTx is FrozenTx with the refusal reason: "" when not frozen,
// ReasonAssetFrozen when only a freeze of the asset applies, ReasonFrozen
// otherwise.
func FreezeReasonTx(ctx context.Context, tx pgx.Tx, org, user, asset uuid.UUID) (string, error) {
	var other, onAsset bool
	if err := tx.QueryRow(ctx, freezeReasonSQL, org, user, asset).Scan(&other, &onAsset); err != nil {
		return "", err
	}
	switch {
	case other:
		return ReasonFrozen, nil
	case onAsset:
		return ReasonAssetFrozen, nil
	}
	return "", nil
}

// FrozenAccountTx is FrozenTx for a connection to an account: the asset is
// the account's.
func FrozenAccountTx(ctx context.Context, tx pgx.Tx, org, user, account uuid.UUID) (bool, error) {
	var asset uuid.UUID
	err := tx.QueryRow(ctx, "SELECT asset_id FROM accounts WHERE org_id = $1 AND id = $2", org, account).Scan(&asset)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	return FrozenTx(ctx, tx, org, user, asset)
}

// FreezeReasonAccountTx is FreezeReasonTx for a connection to an account.
func FreezeReasonAccountTx(ctx context.Context, tx pgx.Tx, org, user, account uuid.UUID) (string, error) {
	var asset uuid.UUID
	err := tx.QueryRow(ctx, "SELECT asset_id FROM accounts WHERE org_id = $1 AND id = $2", org, account).Scan(&asset)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	return FreezeReasonTx(ctx, tx, org, user, asset)
}

// InstallationFrozen returns the active full freeze, nil when there is
// none.
func (s *Store) InstallationFrozen(ctx context.Context) (*Freeze, error) {
	var out *Freeze
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		f, err := activeInstallation(ctx, tx, false)
		out = f
		return err
	})
	return out, err
}

func activeInstallation(ctx context.Context, tx pgx.Tx, lock bool) (*Freeze, error) {
	q := `SELECT ` + installationColumns + ` WHERE f.lifted_at IS NULL`
	if lock {
		q += " FOR UPDATE OF f"
	}
	rows, err := tx.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	f, err := pgx.CollectExactlyOneRow(rows, scanInstallation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &f, err
}

const installationColumns = `f.id, f.reason, f.created_by, f.created_at, f.lifted_at, coalesce(f.lift_method, ''),
	coalesce(f.lift_reason, ''), coalesce(cb.username, '')
	FROM panic_installation_freezes f LEFT JOIN users cb ON cb.id = f.created_by`

func scanInstallation(r pgx.CollectableRow) (Freeze, error) {
	f := Freeze{Scope: ScopeInstallation}
	err := r.Scan(&f.ID, &f.Reason, &f.CreatedBy, &f.CreatedAt, &f.LiftedAt, &f.LiftMethod, &f.LiftReason, &f.CreatedByName)
	return f, err
}

const freezeColumns = `f.id, f.org_id, f.scope, coalesce(f.user_id, '00000000-0000-0000-0000-000000000000'),
	coalesce(f.asset_id, '00000000-0000-0000-0000-000000000000'), f.reason, f.created_by, f.created_at, f.lifted_at, f.lifted_by,
	coalesce(f.lift_reason, ''), coalesce(u.username, ''), coalesce(a.name, ''), coalesce(cb.username, ''), coalesce(lb.username, '')
	FROM panic_freezes f LEFT JOIN users u ON u.id = f.user_id LEFT JOIN history_assets a ON a.org_id = f.org_id AND a.id = f.asset_id
	LEFT JOIN users cb ON cb.id = f.created_by LEFT JOIN users lb ON lb.id = f.lifted_by`

func scanFreeze(r pgx.CollectableRow) (Freeze, error) {
	var f Freeze
	err := r.Scan(&f.ID, &f.Org, &f.Scope, &f.User, &f.Asset, &f.Reason, &f.CreatedBy, &f.CreatedAt, &f.LiftedAt, &f.LiftedBy, &f.LiftReason,
		&f.Username, &f.AssetName, &f.CreatedByName, &f.LiftedByName)
	if f.LiftedAt != nil {
		f.LiftMethod = "administrator"
	}
	return f, err
}

// InstallationHistory returns the full freezes, newest first, at most
// limit (1 to 100).
func (s *Store) InstallationHistory(ctx context.Context, limit int) ([]Freeze, error) {
	limit = max(1, min(limit, 100))
	var out []Freeze
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+installationColumns+` ORDER BY f.created_at DESC LIMIT $1`, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanInstallation)
		return err
	})
	return out, err
}

// List returns the freezes of org, active ones first, then the newest; at
// most limit (1 to 200). active limits it to those not lifted.
func (s *Store) List(ctx context.Context, org uuid.UUID, active bool, limit int) ([]Freeze, error) {
	limit = max(1, min(limit, 200))
	var out []Freeze
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+freezeColumns+`
			WHERE f.org_id = $1 AND (NOT $2 OR f.lifted_at IS NULL)
			ORDER BY f.lifted_at IS NOT NULL, f.created_at DESC LIMIT $3`, org, active, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanFreeze)
		return err
	})
	return out, err
}

// Target names what a targeted freeze covers.
type Target struct {
	Scope Scope
	User  uuid.UUID // ScopeUser: a member of the organization
	Asset uuid.UUID // ScopeAsset: an asset of the organization
}

// FreezeOrg freezes target in org: the organization itself, one of its
// members, or one of its assets. Open connections in scope are marked for
// termination and console sessions in scope revoked, in the same
// transaction.
func (s *Store) FreezeOrg(ctx context.Context, org uuid.UUID, t Target, reason string, by Actor, proof Proof) (Freeze, error) {
	if !ValidReason(reason) {
		return Freeze{}, ErrInvalidReason
	}
	switch {
	case org == uuid.Nil:
		return Freeze{}, ErrNotFound
	case t.Scope == ScopeOrganization && t.User == uuid.Nil && t.Asset == uuid.Nil:
	case t.Scope == ScopeUser && t.User != uuid.Nil && t.Asset == uuid.Nil:
	case t.Scope == ScopeAsset && t.Asset != uuid.Nil && t.User == uuid.Nil:
	default:
		return Freeze{}, ErrInvalid
	}
	now := s.now()
	f := Freeze{ID: uuid.Must(uuid.NewV7()), Org: org, Scope: t.Scope, User: t.User, Asset: t.Asset,
		Reason: strings.TrimSpace(reason), CreatedBy: by.id(), CreatedAt: now}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		// Freezes of one organization are serialized: the "already
		// frozen" check below holds until commit.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "bastionos:panic:"+org.String()); err != nil {
			return err
		}
		var exists bool
		switch t.Scope {
		case ScopeUser:
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2)", org, t.User).
				Scan(&exists); err != nil {
				return err
			}
		case ScopeAsset:
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM assets WHERE org_id = $1 AND id = $2)", org, t.Asset).
				Scan(&exists); err != nil {
				return err
			}
		default:
			exists = true
		}
		if !exists {
			return ErrNotFound
		}
		var dup bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM panic_freezes WHERE org_id = $1 AND lifted_at IS NULL
				AND scope = $2 AND user_id IS NOT DISTINCT FROM $3::uuid AND asset_id IS NOT DISTINCT FROM $4::uuid)`,
			org, t.Scope, nilIfZero(t.User), nilIfZero(t.Asset)).Scan(&dup); err != nil {
			return err
		}
		if dup {
			return ErrAlreadyFrozen
		}
		if _, err := tx.Exec(ctx, `INSERT INTO panic_freezes (id, org_id, scope, user_id, asset_id, reason, created_by, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, f.ID, org, t.Scope, nilIfZero(t.User), nilIfZero(t.Asset), f.Reason, f.CreatedBy, now); err != nil {
			return err
		}
		var err error
		if f.Terminated, err = s.terminate(ctx, tx, org, f, by); err != nil {
			return err
		}
		if f.SessionsRevoked, err = s.revoke(ctx, tx, org, f, by); err != nil {
			return err
		}
		return audit.Append(ctx, tx, s.frozenEvent(org, f, by))
	})
	return f, mapError(err)
}

func (s *Store) frozenEvent(org uuid.UUID, f Freeze, by Actor) audit.Event {
	actor := by.audit()
	target := map[string]string{"freeze_id": f.ID.String(), "scope": string(f.Scope)}
	if f.User != uuid.Nil {
		target["user_id"] = f.User.String()
	}
	if f.Asset != uuid.Nil {
		target["asset_id"] = f.Asset.String()
	}
	data := map[string]any{"reason": f.Reason, "connections_terminated": f.Terminated, "sessions_revoked": f.SessionsRevoked,
		"second_factor": secondFactor(by)}
	return audit.Event{Schema: Frozen, Org: org, Actor: &actor, Target: target, Outcome: audit.Success, Data: data}
}

func secondFactor(by Actor) string {
	switch {
	case by.User == uuid.Nil:
		return "break_glass"
	case by.SecondFactor == "":
		return "none"
	}
	return by.SecondFactor
}

// terminate marks the open connections of org in the scope of f for
// termination; the gateways close them at their next heartbeat. The
// break-glass command marks nothing (a termination names an
// administrator): the heartbeat answers "terminate" anyway.
func (s *Store) terminate(ctx context.Context, tx pgx.Tx, org uuid.UUID, f Freeze, by Actor) (int, error) {
	// $2 and $3 are NULL unless the freeze names a user or an asset.
	const cond = "($2::uuid IS NULL OR user_id = $2) AND ($3::uuid IS NULL OR asset_id = $3)"
	user, asset := nilIfZero(f.User), nilIfZero(f.Asset)
	if by.User == uuid.Nil {
		var n int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM connections WHERE org_id = $1 AND status IN ('authorized', 'active') AND `+cond,
			org, user, asset).Scan(&n)
		return n, err
	}
	reason := "panic: " + f.Reason
	if utf8.RuneCountInString(reason) > MaxReason {
		reason = string([]rune(reason)[:MaxReason])
	}
	// The rows are locked in ID order first, as every transaction that
	// locks several connections does (command reports grouped by
	// connect.commandGroup): an UPDATE alone locks them in no set order,
	// and two such transactions could wait for each other.
	if _, err := tx.Exec(ctx, `SELECT id FROM connections
		WHERE org_id = $1 AND status IN ('authorized', 'active') AND terminate_requested_at IS NULL AND `+cond+`
		ORDER BY id FOR UPDATE`, org, user, asset); err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `UPDATE connections SET terminate_requested_at = $4, terminated_by = $5, terminate_reason = $6
		WHERE org_id = $1 AND status IN ('authorized', 'active') AND terminate_requested_at IS NULL AND `+cond+`
		RETURNING id, user_id, asset_id, account_id, protocol`, org, user, asset, s.now(), by.User, reason)
	if err != nil {
		return 0, err
	}
	type ended struct {
		id, user, asset, account uuid.UUID
		protocol                 string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ended, error) {
		var e ended
		return e, r.Scan(&e.id, &e.user, &e.asset, &e.account, &e.protocol)
	})
	if err != nil {
		return 0, err
	}
	actor := by.audit()
	for _, e := range list {
		if err := audit.Append(ctx, tx, audit.Event{Schema: sessionTerminated, Org: org, Actor: &actor, SessionID: e.id.String(),
			Target:  map[string]string{"asset_id": e.asset.String(), "account_id": e.account.String(), "protocol": e.protocol},
			Outcome: audit.Success,
			Data: map[string]any{"reason": reason, "connection_id": e.id.String(), "user_id": e.user.String(),
				"panic_freeze_id": f.ID.String()}}); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}

// revoke revokes the console sessions in the scope of f, but the actor's
// own: the frozen user's, every member's of a frozen organization, none
// for an asset.
func (s *Store) revoke(ctx context.Context, tx pgx.Tx, org uuid.UUID, f Freeze, by Actor) (int, error) {
	var tag pgconn.CommandTag
	var err error
	switch f.Scope {
	case ScopeUser:
		tag, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL AND id <> $3`,
			f.User, s.now(), by.Session)
	case ScopeOrganization:
		tag, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id IN (SELECT user_id FROM org_members WHERE org_id = $1)
			AND revoked_at IS NULL AND id <> $3`, org, s.now(), by.Session)
	default:
		return 0, nil
	}
	return int(tag.RowsAffected()), err
}

// LiftOrg lifts an active targeted freeze of org. Refused while the
// installation is frozen.
func (s *Store) LiftOrg(ctx context.Context, org, id uuid.UUID, reason string, by Actor, proof Proof) (Freeze, error) {
	if !ValidReason(reason) {
		return Freeze{}, ErrInvalidReason
	}
	var f Freeze
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		full, err := activeInstallation(ctx, tx, false)
		if err != nil {
			return err
		}
		if full != nil {
			return ErrInstallationFrozen
		}
		rows, err := tx.Query(ctx, `SELECT `+freezeColumns+` WHERE f.org_id = $1 AND f.id = $2 FOR UPDATE OF f`, org, id)
		if err != nil {
			return err
		}
		f, err = pgx.CollectExactlyOneRow(rows, scanFreeze)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if !f.Active() {
			return ErrLifted
		}
		now := s.now()
		f.LiftedAt, f.LiftedBy, f.LiftReason, f.LiftMethod, f.LiftedByName = &now, by.id(), strings.TrimSpace(reason), "administrator", by.Username
		if _, err := tx.Exec(ctx, "UPDATE panic_freezes SET lifted_at = $3, lifted_by = $4, lift_reason = $5 WHERE org_id = $1 AND id = $2",
			org, id, now, f.LiftedBy, f.LiftReason); err != nil {
			return err
		}
		actor := by.audit()
		target := map[string]string{"freeze_id": f.ID.String(), "scope": string(f.Scope)}
		if f.User != uuid.Nil {
			target["user_id"] = f.User.String()
		}
		if f.Asset != uuid.Nil {
			target["asset_id"] = f.Asset.String()
		}
		return audit.Append(ctx, tx, audit.Event{Schema: Lifted, Org: org, Actor: &actor, Target: target, Outcome: audit.Success,
			Data: map[string]any{"reason": f.LiftReason, "frozen_for_seconds": int64(now.Sub(f.CreatedAt) / time.Second),
				"second_factor": secondFactor(by)}})
	})
	return f, mapError(err)
}

// FreezeInstallation triggers the full freeze. The freeze is recorded
// first, in its own transaction: from then on every access decision and
// every heartbeat refuses. Open connections are then marked for
// termination and console sessions revoked, organization by organization.
//
// With seal, OpenBao is sealed right after the freeze is recorded, which
// needs the setting openbao_seal_allowed. A seal that fails does not undo
// the freeze: f.OpenBao says so.
func (s *Store) FreezeInstallation(ctx context.Context, reason string, by Actor, proof Proof, seal Sealer) (Freeze, error) {
	if !ValidReason(reason) {
		return Freeze{}, ErrInvalidReason
	}
	now := s.now()
	f := Freeze{ID: uuid.Must(uuid.NewV7()), Scope: ScopeInstallation, Reason: strings.TrimSpace(reason), CreatedBy: by.id(), CreatedAt: now}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		if seal != nil {
			st, err := settingsTx(ctx, tx)
			if err != nil {
				return err
			}
			if !st.OpenBaoSealAllowed {
				return ErrSealNotAllowed
			}
			n, err := seedsInOpenBaoTx(ctx, tx)
			if err != nil {
				return err
			}
			if n > 0 {
				return &SeedsInOpenBaoError{N: n}
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO panic_installation_freezes (id, reason, created_by, created_at) VALUES ($1, $2, $3, $4)`,
			f.ID, f.Reason, f.CreatedBy, now); err != nil {
			return err
		}
		// Recorded with the freeze itself: an effective freeze is never
		// missing from the audit trail, whatever happens next.
		ev := s.frozenEvent(store.SystemOrgID, f, by)
		ev.Data["openbao"] = "keep"
		if seal != nil {
			ev.Data["openbao"] = "seal"
		}
		return audit.Append(ctx, tx, ev)
	})
	if err = mapError(err); err != nil {
		return Freeze{}, err
	}
	// Started before anything else: once sealed, no secret can be read, even
	// by a control plane that would answer "allowed". It takes seconds, in
	// which the gateways' heartbeats end the connections: these are marked
	// meanwhile, or they would be neither counted nor recorded as ended by
	// the freeze.
	sealed := make(chan error, 1)
	if seal != nil {
		go func() {
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			sealed <- seal(sctx)
		}()
	}
	var orgs []uuid.UUID
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	// The freeze holds even if what follows fails: the heartbeats end the
	// connections, and the sessions cannot change anything.
	firstErr := err
	for _, org := range orgs {
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			n, err := s.terminate(ctx, tx, org, Freeze{ID: f.ID, Scope: ScopeOrganization, Reason: f.Reason}, by)
			f.Terminated += n
			return err
		})
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if seal != nil {
		if err := <-sealed; err != nil {
			f.OpenBao, f.OpenBaoError = "seal_failed", err.Error()
		} else {
			f.OpenBao = "sealed"
		}
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $1 WHERE revoked_at IS NULL AND id <> $2", s.now(), by.Session)
		if err != nil {
			return err
		}
		f.SessionsRevoked = int(tag.RowsAffected())
		ev := s.frozenEvent(store.SystemOrgID, f, by)
		ev.Schema = FreezeApplied
		delete(ev.Data, "reason")
		ev.Data["organizations"] = len(orgs)
		if f.OpenBao != "" {
			ev.Data["openbao"] = f.OpenBao
			if f.OpenBaoError != "" {
				ev.Data["openbao_error"] = f.OpenBaoError
			}
		}
		if firstErr != nil {
			ev.Data["incomplete"] = true
		}
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return f, err
	}
	return f, firstErr
}

// SealingFreeze returns the active full freeze when it was asked to seal
// OpenBao too, uuid.Nil otherwise. The freeze's own audit event, written
// with it, says so.
func (s *Store) SealingFreeze(ctx context.Context) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		f, err := activeInstallation(ctx, tx, false)
		if err != nil || f == nil {
			return err
		}
		// The event is dated by the clock of audit, a moment after the
		// freeze.
		rows, err := tx.Query(ctx, `SELECT envelope FROM audit_events
			WHERE org_id = $1 AND schema = $2 AND time >= $3::timestamptz - interval '1 minute' ORDER BY seq`,
			store.SystemOrgID, Frozen, f.CreatedAt)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			var ev struct {
				Target map[string]string `json:"target"`
				Data   struct {
					OpenBao string `json:"openbao"`
				} `json:"data"`
			}
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &ev); err != nil {
				return err
			}
			if ev.Target["freeze_id"] == f.ID.String() && ev.Data.OpenBao == "seal" {
				id = f.ID
			}
		}
		return rows.Err()
	})
	return id, err
}

// LiftInstallationBreakGlass lifts the full freeze without a quorum: the
// break-glass command, run with the database credentials.
func (s *Store) LiftInstallationBreakGlass(ctx context.Context, reason string) (Freeze, error) {
	if !ValidReason(reason) {
		return Freeze{}, ErrInvalidReason
	}
	var f Freeze
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		cur, err := activeInstallation(ctx, tx, true)
		if err != nil {
			return err
		}
		if cur == nil {
			return ErrNotFound
		}
		f = *cur
		return s.liftInstallation(ctx, tx, &f, "break_glass", reason, Actor{}, nil)
	})
	return f, mapError(err)
}

func (s *Store) liftInstallation(ctx context.Context, tx pgx.Tx, f *Freeze, method, reason string, by Actor, holders []string) error {
	now := s.now()
	f.LiftedAt, f.LiftMethod, f.LiftReason = &now, method, strings.TrimSpace(reason)
	if _, err := tx.Exec(ctx, "UPDATE panic_installation_freezes SET lifted_at = $2, lift_method = $3, lift_reason = $4 WHERE id = $1",
		f.ID, now, method, f.LiftReason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM panic_presentations WHERE purpose = 'lift'"); err != nil {
		return err
	}
	actor := by.audit()
	data := map[string]any{"reason": f.LiftReason, "method": method, "frozen_for_seconds": int64(now.Sub(f.CreatedAt) / time.Second)}
	if holders != nil {
		data["holders"] = holders
	}
	return audit.Append(ctx, tx, audit.Event{Schema: Lifted, Org: store.SystemOrgID, Actor: &actor,
		Target: map[string]string{"freeze_id": f.ID.String(), "scope": string(ScopeInstallation)}, Outcome: audit.Success, Data: data})
}

func nilIfZero(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func mapError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return ErrAlreadyFrozen
		case "23503":
			return ErrNotFound
		case "23514", "22P02":
			return ErrInvalid
		}
	}
	return err
}
