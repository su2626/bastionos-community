// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// ErrInUse is returned when deleting an asset or an account that a
// connection, a policy (access, command or masking) or a zone (its jump account)
// refers to. Connections are the history
// of the bastion: such an asset or account can only be disabled.
var ErrInUse = errors.New("the asset or account is in use")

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
}

// deleteAccountRows removes accounts that nothing refers to any more:
// their short-lived web terminal tickets and database connection tokens,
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
		if _, err := tx.Exec(ctx, "DELETE FROM accounts WHERE org_id = $1 AND id = $2", org, a.id); err != nil {
			return inUse(err)
		}
	}
	return nil
}

// destroySecrets destroys the secrets of deleted accounts, inside the
// transaction that deleted them: if only the commit then fails, the
// account still claims a secret that no longer exists, which fails safely
// at checkout, rather than leaving a secret that nothing refers to.
func destroySecrets(ctx context.Context, v Vault, org uuid.UUID, accounts []deletedAccount) error {
	if v == nil {
		return nil
	}
	for _, a := range accounts {
		// Destroyed even when the account records none: a previous write
		// may have reached the vault without being committed.
		if err := v.DestroyAll(ctx, SecretPath(org, a.id)); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
	}
	return nil
}

// DeleteAccount deletes an account no connection and no policy (access, command or masking)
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
		return destroySecrets(ctx, v, org, []deletedAccount{a})
	})
}

// errSecretAdded is returned by the last step of DeleteAsset when an
// account was given a secret after the secrets were destroyed.
var errSecretAdded = errors.New("an account of the asset was given a secret meanwhile")

// lockAssetForDelete locks an asset and its accounts (none is added, given
// a secret or used meanwhile) and returns its name and accounts, or
// ErrInUse when a connection or a policy (access, command or masking) refers to the asset or
// to one of its accounts.
func lockAssetForDelete(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (string, []deletedAccount, error) {
	var name string
	if err := tx.QueryRow(ctx, "SELECT name FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&name); err != nil {
		return "", nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id, username, secret_ref IS NOT NULL FROM accounts
		WHERE org_id = $1 AND asset_id = $2 ORDER BY id FOR UPDATE`, org, id)
	if err != nil {
		return "", nil, err
	}
	accounts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (deletedAccount, error) {
		var a deletedAccount
		return a, r.Scan(&a.id, &a.username, &a.hasSecret)
	})
	if err != nil {
		return "", nil, err
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connections WHERE org_id = $1 AND asset_id = $2)
		OR EXISTS (SELECT 1 FROM access_policy_targets t WHERE t.org_id = $1
			AND (t.asset_id = $2 OR t.account_id IN (SELECT a.id FROM accounts a WHERE a.org_id = $1 AND a.asset_id = $2)))
		OR EXISTS (SELECT 1 FROM command_policy_targets t WHERE t.org_id = $1
			AND (t.asset_id = $2 OR t.account_id IN (SELECT a.id FROM accounts a WHERE a.org_id = $1 AND a.asset_id = $2)))
		OR EXISTS (SELECT 1 FROM masking_policy_targets t WHERE t.org_id = $1
			AND (t.asset_id = $2 OR t.account_id IN (SELECT a.id FROM accounts a WHERE a.org_id = $1 AND a.asset_id = $2)))
		OR EXISTS (SELECT 1 FROM accounts a WHERE a.org_id = $1 AND a.asset_id = $2
			AND (EXISTS (SELECT 1 FROM zones z WHERE z.org_id = $1 AND z.jump_account_id = a.id)
				OR EXISTS (SELECT 1 FROM connections c WHERE c.org_id = $1 AND c.jump_account_id = a.id)))`,
		org, id).Scan(&used); err != nil {
		return "", nil, err
	}
	if used {
		return "", nil, ErrInUse
	}
	return name, accounts, nil
}

// DeleteAsset deletes an asset, with its accounts and their secrets, when
// no connection and no policy (access, command or masking) refers to the asset or to one of its
// accounts (ErrInUse otherwise). v is as for DeleteAccount.
//
// Destroying a secret cannot be rolled back, so the secrets go first, one
// account at a time, each destruction committed as the account having no
// secret any more (DeleteSecret, audited). If the vault fails midway, the
// asset stays with some accounts without a secret, as recorded, and the
// delete can be tried again. Only then are the asset and its accounts
// deleted, in one transaction that touches no vault: if an account was
// given a secret meanwhile, the whole is tried again, at most three times.
func (s *Store) DeleteAsset(ctx context.Context, v Vault, org, id uuid.UUID) error {
	for attempt := 1; ; attempt++ {
		var accounts []deletedAccount
		if err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
			var err error
			_, accounts, err = lockAssetForDelete(ctx, tx, org, id)
			return err
		}); err != nil {
			return err
		}
		if v == nil {
			for _, a := range accounts {
				if a.hasSecret {
					return fmt.Errorf("%w: no secret store configured", ErrVaultUnavailable)
				}
			}
		} else {
			for _, a := range accounts {
				// Destroyed even when the account records none: a previous
				// write may have reached the vault without being committed.
				if _, err := s.DeleteSecret(ctx, v, org, a.id); err != nil && !errors.Is(err, iam.ErrNotFound) {
					return err
				}
			}
		}
		err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
			name, accounts, err := lockAssetForDelete(ctx, tx, org, id)
			if err != nil {
				return err
			}
			usernames := make([]string, 0, len(accounts))
			for _, a := range accounts {
				if a.hasSecret {
					return errSecretAdded
				}
				usernames = append(usernames, a.username)
			}
			if err := changed(ctx, tx, org, "asset", "delete", id, map[string]any{"name": name, "accounts": usernames}); err != nil {
				return err
			}
			if err := deleteAccountRows(ctx, tx, nil, org, accounts); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM assets WHERE org_id = $1 AND id = $2", org, id); err != nil {
				return inUse(err)
			}
			return nil
		})
		if !errors.Is(err, errSecretAdded) || attempt == 3 {
			return err
		}
	}
}
