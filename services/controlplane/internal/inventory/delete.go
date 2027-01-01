// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// ErrInUse is returned when deleting an account that the history, a policy
// (access, command, masking or clipboard) or a zone (its jump account)
// refers to: such an account can only be disabled, or go with its asset.
var ErrInUse = errors.New("the account is in use")

// Errors of ApproveDeletion.
var (
	// ErrAssetActive: only a disabled asset is deleted.
	ErrAssetActive = errors.New("the asset is not disabled")
	// ErrOpenSessions: a connection to the asset, or through it, is open.
	ErrOpenSessions = errors.New("the asset has open sessions")
	// ErrJumpHost: a zone goes through an account of the asset.
	ErrJumpHost = errors.New("the asset is the jump host of a zone")
)

// inUse maps a foreign key violation raised by a delete: a connection
// recorded between the checks and the delete still refers to the row.
func inUse(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23503" {
		return ErrInUse
	}
	return err
}

type deletedAccount struct {
	id        uuid.UUID
	username  string
	hasSecret bool
	// credentialType is read by lockAssetForDelete only.
	credentialType string
}

// deleteAccountRows removes accounts that nothing refers to any more:
// their short-lived web terminal tickets, launch codes and database connection tokens,
// then their rows. Their secrets
// are destroyed afterwards (destroySecrets), so a failing delete destroys
// nothing. It refuses up front when a secret would be left in a vault
// that is not configured.
func deleteAccountRows(ctx context.Context, tx pgx.Tx, v Vault, org uuid.UUID, accounts []deletedAccount) error {
	for _, a := range accounts {
		if a.hasSecret && v == nil {
			return fmt.Errorf("%w: no secret store configured", ErrVaultUnavailable)
		}
	}
	for _, a := range accounts {
		if _, err := tx.Exec(ctx, "DELETE FROM terminal_tickets WHERE org_id = $1 AND account_id = $2", org, a.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM database_tokens WHERE org_id = $1 AND account_id = $2", org, a.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM launch_codes WHERE org_id = $1 AND account_id = $2", org, a.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM accounts WHERE org_id = $1 AND id = $2", org, a.id); err != nil {
			return inUse(err)
		}
	}
	return nil
}

// destroySecrets destroys the secrets of deleted accounts, inside the
// transaction that deleted them: if only the commit then fails, the
// account still claims a secret that no longer exists, which fails safely
// at checkout, rather than leaving a secret that nothing refers to. It
// answers how many accounts it went through before failing.
func destroySecrets(ctx context.Context, v Vault, org uuid.UUID, accounts []deletedAccount) (int, error) {
	if v == nil {
		return 0, nil
	}
	for i, a := range accounts {
		// Destroyed even when the account records none: a previous write
		// may have reached the vault without being committed.
		if err := v.DestroyAll(ctx, SecretPath(org, a.id)); err != nil {
			return i, fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
	}
	return len(accounts), nil
}

// DeleteAccount deletes an account no connection and no policy (access, command, masking or clipboard)
// refers to (ErrInUse otherwise), with its secret. v may be nil when no
// secret store is configured: an account with a secret is then kept
// (ErrVaultUnavailable).
func (s *Store) DeleteAccount(ctx context.Context, v Vault, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		a := deletedAccount{id: id}
		var asset uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT asset_id, username, secret_ref IS NOT NULL FROM accounts WHERE org_id = $1 AND id = $2 FOR UPDATE",
			org, id).Scan(&asset, &a.username, &a.hasSecret); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM access_policy_targets WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM command_policy_targets WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM masking_policy_targets WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM clipboard_policy_targets WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM connection_reviews WHERE org_id = $1 AND account_id = $2)
			OR EXISTS (SELECT 1 FROM zones WHERE org_id = $1 AND jump_account_id = $2)
			OR EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND jump_account_id = $2)`, org, id).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrInUse
		}
		if err := changed(ctx, tx, org, "account", "delete", id, map[string]any{
			"asset_id": asset.String(), "username": a.username}); err != nil {
			return err
		}
		if err := deleteAccountRows(ctx, tx, v, org, []deletedAccount{a}); err != nil {
			return err
		}
		_, err := destroySecrets(ctx, v, org, []deletedAccount{a})
		return err
	})
}

// lockedAsset is an asset about to be deleted, with its accounts.
type lockedAsset struct {
	name     string
	accounts []deletedAccount
}

func (a lockedAsset) ids() []uuid.UUID {
	out := make([]uuid.UUID, 0, len(a.accounts))
	for _, c := range a.accounts {
		out = append(out, c.id)
	}
	return out
}

// lockAssetForDelete locks an asset and its accounts (none is added, given
// a secret or used meanwhile). It answers ErrAssetActive unless the asset
// is disabled, ErrJumpHost when a zone goes through one of them, and
// ErrOpenSessions when a connection to the asset or through it is open.
func lockAssetForDelete(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (lockedAsset, error) {
	var a lockedAsset
	var status string
	if err := tx.QueryRow(ctx, "SELECT name, status FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&a.name, &status); err != nil {
		return a, err
	}
	if status != iam.StatusDisabled {
		return a, ErrAssetActive
	}
	rows, err := tx.Query(ctx, `SELECT id, username, secret_ref IS NOT NULL, credential_type FROM accounts
		WHERE org_id = $1 AND asset_id = $2 ORDER BY id FOR UPDATE`, org, id)
	if err != nil {
		return a, err
	}
	if a.accounts, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (deletedAccount, error) {
		var c deletedAccount
		return c, r.Scan(&c.id, &c.username, &c.hasSecret, &c.credentialType)
	}); err != nil {
		return a, err
	}
	var jump, open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zones WHERE org_id = $1 AND jump_account_id = ANY($3)),
		EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND asset_id = $2 AND status IN ('authorized', 'active'))
		OR EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND jump_account_id = ANY($3) AND status IN ('authorized', 'active'))`,
		org, id, a.ids()).Scan(&jump, &open); err != nil {
		return a, err
	}
	switch {
	case jump:
		return a, ErrJumpHost
	case open:
		return a, ErrOpenSessions
	}
	return a, nil
}

// policyKind is a kind of policy that names assets and accounts. Its
// tables are <kind>_policies and <kind>_policy_targets.
type policyKind struct {
	table, targets string
	resource       string // in the audit
	touch          string // what a change sets
}

var policyKinds = []policyKind{
	{"access_policies", "access_policy_targets", "access_policy", "updated_at = now()"},
	{"command_policies", "command_policy_targets", "command_policy", "version = version + 1, updated_at = now()"},
	{"masking_policies", "masking_policy_targets", "masking_policy", "version = version + 1, updated_at = now()"},
	{"clipboard_policies", "clipboard_policy_targets", "clipboard_policy", "version = version + 1, updated_at = now()"},
}

// namedPolicy is a policy that names an asset or its accounts; only is
// true when it names nothing else.
type namedPolicy struct {
	id   uuid.UUID
	name string
	only bool
}

func (k policyKind) naming(ctx context.Context, tx pgx.Tx, org, asset uuid.UUID, accounts []uuid.UUID, lock string) ([]namedPolicy, error) {
	// #nosec G202 -- table names of policyKinds
	rows, err := tx.Query(ctx, `SELECT p.id, p.name, NOT EXISTS (SELECT 1 FROM `+k.targets+` t WHERE t.org_id = $1 AND t.policy_id = p.id
			AND (t.asset_id = $2 OR t.account_id = ANY($3)) IS NOT TRUE)
		FROM `+k.table+` p WHERE p.org_id = $1 AND EXISTS (SELECT 1 FROM `+k.targets+` t WHERE t.org_id = $1 AND t.policy_id = p.id
			AND (t.asset_id = $2 OR t.account_id = ANY($3)))
		ORDER BY p.id`+lock, org, asset, accounts)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (namedPolicy, error) {
		var p namedPolicy
		return p, r.Scan(&p.id, &p.name, &p.only)
	})
}

// forget takes an asset and its accounts out of the policies of the kind.
// A policy that names nothing else is deleted: left without a target, a
// command, masking or clipboard policy would apply to every asset.
func (k policyKind) forget(ctx context.Context, tx pgx.Tx, org, asset uuid.UUID, name string, accounts []uuid.UUID) error {
	// Locked first, then read: a policy changed meanwhile may name others.
	if _, err := k.naming(ctx, tx, org, asset, accounts, " FOR UPDATE OF p"); err != nil {
		return err
	}
	policies, err := k.naming(ctx, tx, org, asset, accounts, "")
	if err != nil {
		return err
	}
	for _, p := range policies {
		action := "remove_asset"
		if p.only {
			action = "delete"
			// #nosec G202 -- table names of policyKinds
			if _, err := tx.Exec(ctx, "DELETE FROM "+k.table+" WHERE org_id = $1 AND id = $2", org, p.id); err != nil {
				return err
			}
		} else {
			// #nosec G202 -- table names of policyKinds
			if _, err := tx.Exec(ctx, "DELETE FROM "+k.targets+" WHERE org_id = $1 AND policy_id = $2 AND (asset_id = $3 OR account_id = ANY($4))",
				org, p.id, asset, accounts); err != nil {
				return err
			}
			// #nosec G202 -- table names of policyKinds
			if _, err := tx.Exec(ctx, "UPDATE "+k.table+" SET "+k.touch+" WHERE org_id = $1 AND id = $2", org, p.id); err != nil {
				return err
			}
		}
		if err := changed(ctx, tx, org, k.resource, action, p.id, map[string]any{
			"name": p.name, "asset_id": asset.String(), "asset": name, "reason": "asset_deleted"}); err != nil {
			return err
		}
	}
	return nil
}

// AssetDeletion is what deleting an asset would take.
type AssetDeletion struct {
	// Sessions counts its connections, OpenSessions those still open, to
	// it or through it: it cannot be deleted until they end.
	Sessions, OpenSessions int64
	LastSession            *time.Time
	Recordings             int64
	RecordingBytes         int64
	Commands               int64
	Transfers              int64
	// PoliciesChanged stop naming it; PoliciesDeleted named nothing else.
	PoliciesChanged, PoliciesDeleted int
	// Zones go through it: it cannot be deleted until they do not.
	Zones []string
}

// AssetDeletion tells what deleting an asset would take.
func (s *Store) AssetDeletion(ctx context.Context, org, id uuid.UUID) (AssetDeletion, error) {
	d := AssetDeletion{Zones: []string{}}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var found bool
		if err := tx.QueryRow(ctx, "SELECT true FROM assets WHERE org_id = $1 AND id = $2", org, id).Scan(&found); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT id FROM accounts WHERE org_id = $1 AND asset_id = $2", org, id)
		if err != nil {
			return err
		}
		accounts, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		if accounts == nil {
			accounts = []uuid.UUID{}
		}
		if err := tx.QueryRow(ctx, `WITH c AS (SELECT id, status, authorized_at FROM connections WHERE org_id = $1 AND asset_id = $2)
			SELECT (SELECT count(*) FROM c), (SELECT max(authorized_at) FROM c),
				(SELECT count(*) FROM connections WHERE org_id = $1 AND status IN ('authorized', 'active')
					AND (asset_id = $2 OR jump_account_id = ANY($3))),
				(SELECT count(*) FROM recordings r JOIN c ON c.id = r.connection_id WHERE r.org_id = $1 AND r.status = 'stored'),
				(SELECT coalesce(sum(r.size_bytes), 0)::bigint FROM recordings r JOIN c ON c.id = r.connection_id WHERE r.org_id = $1 AND r.status = 'stored'),
				(SELECT count(*) FROM commands x JOIN c ON c.id = x.connection_id WHERE x.org_id = $1),
				(SELECT count(*) FROM file_transfers x JOIN c ON c.id = x.connection_id WHERE x.org_id = $1)`, org, id, accounts).
			Scan(&d.Sessions, &d.LastSession, &d.OpenSessions, &d.Recordings, &d.RecordingBytes, &d.Commands, &d.Transfers); err != nil {
			return err
		}
		for _, k := range policyKinds {
			ps, err := k.naming(ctx, tx, org, id, accounts, "")
			if err != nil {
				return err
			}
			for _, p := range ps {
				if p.only {
					d.PoliciesDeleted++
				} else {
					d.PoliciesChanged++
				}
			}
		}
		rows, err = tx.Query(ctx, "SELECT name FROM zones WHERE org_id = $1 AND jump_account_id = ANY($2) ORDER BY name", org, accounts)
		if err != nil {
			return err
		}
		zones, err := pgx.CollectRows(rows, pgx.RowTo[string])
		d.Zones = append(d.Zones, zones...)
		return err
	})
	return d, err
}

// What a deleted asset's history becomes (deleted_assets.history).
const (
	HistoryKept    = "kept"
	HistoryErasing = "erasing"
)

// deleteAssetTimeout bounds the deletion of an asset, which goes on when
// the caller hangs up.
const deleteAssetTimeout = 2 * time.Minute

// ApproveDeletion approves a pending deletion request as by, and deletes
// its asset with its accounts and their secrets, in one transaction; the
// asset is taken out of the policies that name it (ADR-0164, ADR-0165).
// Its connections, recordings, commands and file transfers stay, under its
// name, or are erased by the control plane afterwards when the request
// says so (connect.EraseHistory). The caller has checked that by may
// approve it; own allows it for who asked. It answers ErrRequestDecided
// when the request is no longer pending, ErrOwnRequest, ErrAssetActive
// until the asset is disabled, ErrOpenSessions while a session is open and
// ErrJumpHost while a zone goes through it: the request then stays
// pending. v is as for DeleteAccount.
//
// Destroying a secret cannot be rolled back, so it comes last, in the
// transaction that locks the asset and has already deleted everything: a
// refused deletion destroys nothing, and no connection to the asset can be
// authorized in between. If the vault fails midway, the asset stays and
// the accounts whose secret is gone are recorded without one; the delete
// can be tried again.
func (s *Store) ApproveDeletion(ctx context.Context, v Vault, org, request, by uuid.UUID, comment string, own bool) (DeletionRequest, error) {
	comment, ok := cleanText(comment)
	if !ok {
		return DeletionRequest{}, iam.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteAssetTimeout)
	defer cancel()
	var partial error
	var out DeletionRequest
	if err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		q, err := deletionRequest(ctx, tx, org, request, false)
		if err != nil {
			return err
		}
		if q.Status != DeletionPending {
			return ErrRequestDecided
		}
		// The asset first, as when a request is made.
		a, err := lockAssetForDelete(ctx, tx, org, q.Asset)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRequestDecided
		} else if err != nil {
			return err
		}
		if q, err = deletionRequest(ctx, tx, org, request, true); err != nil {
			return err
		}
		if q.Status != DeletionPending {
			return ErrRequestDecided
		}
		if q.RequestedBy == by && !own {
			return ErrOwnRequest
		}
		rows, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		if err := decideDeletion(ctx, rows, q, DeletionApproved, by, comment); err != nil {
			return err
		}
		if err := deleteAssetTx(ctx, rows, v, q, a); err != nil {
			return err
		}
		if out, err = deletionRequest(ctx, rows, org, request, false); err != nil {
			return err
		}
		destroyed, err := destroySecrets(ctx, v, org, a.accounts)
		if err == nil {
			return rows.Commit(ctx)
		}
		if destroyed == 0 {
			return err
		}
		partial = err
		if err := rows.Rollback(ctx); err != nil {
			return err
		}
		return forgetSecrets(ctx, tx, org, a.accounts[:destroyed])
	}); err != nil {
		return DeletionRequest{}, err
	}
	return out, partial
}

// forgetSecrets records that the secrets of accounts were destroyed.
func forgetSecrets(ctx context.Context, tx pgx.Tx, org uuid.UUID, accounts []deletedAccount) error {
	for _, c := range accounts {
		if !c.hasSecret {
			continue
		}
		if err := secretDeleted(ctx, tx, org, c); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET secret_ref = NULL, secret_updated_at = NULL, secret_from_template = false, updated_at = $3
			WHERE org_id = $1 AND id = $2`, org, c.id, now()); err != nil {
			return err
		}
	}
	return nil
}

// secretDeleted audits the end of an account's secret, and ends the
// rotation that was waiting on it. It answers ErrRotationOpen while one
// runs.
func secretDeleted(ctx context.Context, tx pgx.Tx, org uuid.UUID, c deletedAccount) error {
	superseded, err := supersedeRotation(ctx, tx, org, c.id)
	if err != nil || !c.hasSecret {
		return err
	}
	extra := map[string]any{"credential_type": c.credentialType}
	if superseded != uuid.Nil {
		extra["superseded_rotation_id"] = superseded.String()
	}
	return changed(ctx, tx, org, "account", "secret.delete", c.id, extra)
}

// deleteAssetTx deletes what the database holds of the asset of q, which
// the caller locked. The secrets are left to the caller.
func deleteAssetTx(ctx context.Context, tx pgx.Tx, v Vault, q DeletionRequest, a lockedAsset) error {
	org, id := q.Org, q.Asset
	usernames := make([]string, 0, len(a.accounts))
	for _, c := range a.accounts {
		if err := secretDeleted(ctx, tx, org, c); err != nil {
			return err
		}
		usernames = append(usernames, c.username)
	}
	history := HistoryKept
	if q.Erase {
		history = HistoryErasing
	}
	if err := changed(ctx, tx, org, "asset", "delete", id, map[string]any{"name": a.name, "accounts": usernames, "history": history,
		"request_id": q.ID.String(), "requested_by": q.RequestedBy.String(), "requested_by_username": q.Requester}); err != nil {
		return err
	}
	for _, k := range policyKinds {
		if err := k.forget(ctx, tx, org, id, a.name, a.ids()); err != nil {
			return err
		}
	}
	by, err := json.Marshal(audit.ActorFrom(ctx))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deleted_assets (org_id, id, name, address, platform, history, deleted_by)
		SELECT org_id, id, name, address, platform, $3, $4 FROM assets WHERE org_id = $1 AND id = $2`, org, id, history, by); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deleted_accounts (org_id, id, asset_id, username, privileged)
		SELECT org_id, id, asset_id, username, privileged FROM accounts WHERE org_id = $1 AND asset_id = $2`, org, id); err != nil {
		return err
	}
	if err := deleteAccountRows(ctx, tx, v, org, a.accounts); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM assets WHERE org_id = $1 AND id = $2", org, id)
	return err
}
