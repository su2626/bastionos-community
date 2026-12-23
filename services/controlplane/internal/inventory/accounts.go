// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Credential types of an account.
const (
	CredentialPassword = "password"
	CredentialSSHKey   = "ssh_key"
	// CredentialToken is a bearer token, with the certificate of the
	// authority of the server that accepts it: a Kubernetes cluster's
	// service account (ADR-0072).
	CredentialToken = "token"
	// CredentialCertificate is a client certificate OpenBao issues for each
	// connection to a database (ADR-0090); the secret, optional, holds a
	// password the gateway also signs in with.
	CredentialCertificate = "certificate"
)

// Account is an identity used on one asset (root, Administrator, a
// database role). Its secret lives in OpenBao (EP-SEC-02); the inventory
// only knows whether one is set.
type Account struct {
	ID             uuid.UUID
	OrgID          uuid.UUID
	AssetID        uuid.UUID
	Username       string
	CredentialType string
	Privileged     bool
	// ServiceAccount is an account BastionOS keeps for its own use
	// (ADR-0153): it pushes the secrets of the asset's other accounts and
	// is never offered to a person. It is privileged, of type certificate
	// (an SSH certificate), password or ssh_key, and an asset has at most
	// one active.
	ServiceAccount bool
	Description    string
	HasSecret      bool
	// SecretUpdatedAt is when the secret was last stored; nil without one.
	SecretUpdatedAt *time.Time
	// TemplateID is the reusable account the account was made from
	// (ADR-0028); uuid.Nil for an account of its own.
	TemplateID uuid.UUID
	// SecretFromTemplate is true while the account uses its template's
	// secret.
	SecretFromTemplate bool
	Status             string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// AccountCreate describes a new account. Usernames are unique per asset,
// compared exactly, and immutable.
type AccountCreate struct {
	Username       string
	CredentialType string
	Privileged     bool
	ServiceAccount bool
	Description    string
}

const accountColumns = `id, org_id, asset_id, username, credential_type, privileged, service_account, description,
	secret_ref IS NOT NULL, secret_updated_at, coalesce(template_id, '00000000-0000-0000-0000-000000000000'), secret_from_template,
	status, created_at, updated_at`

func scanAccount(row pgx.CollectableRow) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.OrgID, &a.AssetID, &a.Username, &a.CredentialType, &a.Privileged, &a.ServiceAccount, &a.Description,
		&a.HasSecret, &a.SecretUpdatedAt, &a.TemplateID, &a.SecretFromTemplate, &a.Status, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

func validUsername(s string) bool {
	if s == "" || len([]rune(s)) > 128 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func validCredentialType(s string) bool {
	return validTemplateCredentialType(s) || s == CredentialCertificate
}

// validTemplateCredentialType is the credential type of a reusable account:
// one whose secret can be shared, so not a certificate (ADR-0090).
func validTemplateCredentialType(s string) bool {
	return s == CredentialPassword || s == CredentialSSHKey || s == CredentialToken
}

// CreateAccountTx creates an active account on asset in tx, a transaction
// scoped to org.
func CreateAccountTx(ctx context.Context, tx pgx.Tx, org, asset uuid.UUID, c AccountCreate) (Account, error) {
	c.Description = strings.TrimSpace(c.Description)
	if !validUsername(c.Username) || !validCredentialType(c.CredentialType) || !validDescription(c.Description) {
		return Account{}, iam.ErrInvalid
	}
	if c.ServiceAccount {
		if !validServiceAccount(c.Privileged, c.CredentialType) {
			return Account{}, ErrServiceAccount
		}
		if err := oneServiceAccountTx(ctx, tx, org, asset, uuid.Nil); err != nil {
			return Account{}, err
		}
	}
	rows, err := tx.Query(ctx, `INSERT INTO accounts (id, org_id, asset_id, username, credential_type, privileged, service_account, description)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+accountColumns,
		newID(), org, asset, c.Username, c.CredentialType, c.Privileged, c.ServiceAccount, c.Description)
	if err != nil {
		return Account{}, mapError(err)
	}
	a, err := pgx.CollectExactlyOneRow(rows, scanAccount)
	if err != nil {
		return Account{}, mapError(err)
	}
	return a, changed(ctx, tx, org, "account", "create", a.ID, map[string]any{
		"asset_id": asset.String(), "username": a.Username, "credential_type": a.CredentialType, "privileged": a.Privileged,
		"service_account": a.ServiceAccount})
}

// CreateAccount creates an active account on asset.
func (s *Store) CreateAccount(ctx context.Context, org, asset uuid.UUID, c AccountCreate) (Account, error) {
	var a Account
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		a, err = CreateAccountTx(ctx, tx, org, asset, c)
		return err
	})
	return a, err
}

// GetAccount returns one account of org.
func (s *Store) GetAccount(ctx context.Context, org, id uuid.UUID) (Account, error) {
	var a Account
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+accountColumns+" FROM accounts WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		a, err = pgx.CollectExactlyOneRow(rows, scanAccount)
		return err
	})
	return a, err
}

// ListAccounts returns one page of the accounts of an asset in creation
// order; ErrNotFound when the asset is not in org.
func (s *Store) ListAccounts(ctx context.Context, org, asset uuid.UUID, p iam.Page) ([]Account, string, error) {
	limit := limitOf(p)
	var out []Account
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM assets WHERE org_id = $1 AND id = $2)", org, asset).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return iam.ErrNotFound
		}
		rows, err := tx.Query(ctx, "SELECT "+accountColumns+` FROM accounts
			WHERE org_id = $1 AND asset_id = $2 AND id > $3 ORDER BY id LIMIT $4`, org, asset, p.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanAccount)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(a Account) uuid.UUID { return a.ID })
	return out, next, nil
}

// AccountUpdate holds the fields to change; nil fields are kept.
type AccountUpdate struct {
	CredentialType *string
	Privileged     *bool
	ServiceAccount *bool
	Description    *string
	Status         *string
}

// UpdateAccount changes an account. The username is immutable: a
// different account is a new account.
func (s *Store) UpdateAccount(ctx context.Context, org, id uuid.UUID, up AccountUpdate) (Account, error) {
	if up == (AccountUpdate{}) {
		return Account{}, iam.ErrInvalid
	}
	if (up.CredentialType != nil && !validCredentialType(*up.CredentialType)) || (up.Status != nil && !validStatus(*up.Status)) {
		return Account{}, iam.ErrInvalid
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Account{}, iam.ErrInvalid
		}
		up.Description = &v
	}
	var a Account
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if up.CredentialType != nil {
			// The stored secret is of the current type: changing it would
			// leave a secret the gateway cannot use.
			// An account following its template takes the template's next
			// secret, of the template's type.
			var current string
			var hasSecret, fromTemplate bool
			if err := tx.QueryRow(ctx, "SELECT credential_type, secret_ref IS NOT NULL, secret_from_template FROM accounts WHERE org_id = $1 AND id = $2 FOR UPDATE",
				org, id).Scan(&current, &hasSecret, &fromTemplate); err != nil {
				return err
			}
			if (hasSecret || fromTemplate) && current != *up.CredentialType {
				return ErrHasSecret
			}
			// A rotation in progress, a first push included (ADR-0086),
			// writes a secret of the current type.
			if current != *up.CredentialType {
				var open bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM account_rotations WHERE org_id = $1 AND account_id = $2
					AND status IN ('pending', 'running', 'uncertain'))`, org, id).Scan(&open); err != nil {
					return err
				}
				if open {
					return ErrRotationOpen
				}
			}
		}
		if err := checkServiceAccountTx(ctx, tx, org, id, up); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE accounts SET
				credential_type = COALESCE($3, credential_type),
				privileged = COALESCE($4, privileged),
				description = COALESCE($5, description),
				status = COALESCE($6, status),
				updated_at = $7,
				service_account = COALESCE($8, service_account)
			WHERE org_id = $1 AND id = $2 RETURNING `+accountColumns,
			org, id, up.CredentialType, up.Privileged, up.Description, up.Status, now(), up.ServiceAccount)
		if err != nil {
			return err
		}
		if a, err = pgx.CollectExactlyOneRow(rows, scanAccount); err != nil {
			return err
		}
		return changed(ctx, tx, org, "account", "update", id, map[string]any{"fields": fieldNames(map[string]bool{
			"credential_type": up.CredentialType != nil, "privileged": up.Privileged != nil, "service_account": up.ServiceAccount != nil,
			"description": up.Description != nil, "status": up.Status != nil})})
	})
	return a, err
}

// validServiceAccount reports whether an account may be a service account
// (ADR-0153): privileged, signing in with an SSH certificate issued for
// each connection (ADR-0120), a password or an SSH key.
func validServiceAccount(privileged bool, credentialType string) bool {
	return privileged && (credentialType == CredentialCertificate || credentialType == CredentialPassword || credentialType == CredentialSSHKey)
}

// checkServiceAccountTx refuses an update that would leave a service
// account unprivileged or of another credential type (ErrServiceAccount).
// The database checks it too; this names the error.
func checkServiceAccountTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, up AccountUpdate) error {
	if up.ServiceAccount == nil && up.Privileged == nil && up.CredentialType == nil && up.Status == nil {
		return nil
	}
	var service, privileged, fromTemplate bool
	var credentialType, status string
	var asset uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT service_account, privileged, credential_type, status, asset_id, secret_from_template FROM accounts
		WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).Scan(&service, &privileged, &credentialType, &status, &asset, &fromTemplate); err != nil {
		return err
	}
	wasActiveService := service && status == iam.StatusActive
	if up.ServiceAccount != nil {
		service = *up.ServiceAccount
	}
	if up.Privileged != nil {
		privileged = *up.Privileged
	}
	if up.CredentialType != nil {
		credentialType = *up.CredentialType
	}
	if up.Status != nil {
		status = *up.Status
	}
	// A service account's secret is its own: one secret, one asset.
	if service && (!validServiceAccount(privileged, credentialType) || fromTemplate) {
		return ErrServiceAccount
	}
	if service && status == iam.StatusActive && !wasActiveService {
		return oneServiceAccountTx(ctx, tx, org, asset, id)
	}
	return nil
}

// oneServiceAccountTx refuses a second active service account on asset
// (ErrServiceAccountExists); except is the account being changed.
func oneServiceAccountTx(ctx context.Context, tx pgx.Tx, org, asset, except uuid.UUID) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE org_id = $1 AND asset_id = $2 AND id <> $3
		AND service_account AND status = 'active')`, org, asset, except).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrServiceAccountExists
	}
	return nil
}
