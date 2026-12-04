// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Template is a reusable account (ADR-0028): defined once, given to the
// assets chosen. Each asset gets an ordinary account that remembers its
// template and, unless it has a secret of its own, uses the template's.
type Template struct {
	ID              uuid.UUID
	OrgID           uuid.UUID
	Name            string
	Username        string
	CredentialType  string
	Privileged      bool
	Description     string
	HasSecret       bool
	SecretUpdatedAt *time.Time
	Status          string
	// Accounts counts the accounts made from the template, and Following
	// those of them that use its secret.
	Accounts  int
	Following int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TemplateCreate describes a new template; the username is immutable.
type TemplateCreate struct {
	Name           string
	Username       string
	CredentialType string
	Privileged     bool
	Description    string
}

// TemplateUpdate holds the fields to change; nil fields are kept. Changes
// apply to the template only: the accounts made from it keep theirs,
// except the secret.
type TemplateUpdate struct {
	Name           *string
	CredentialType *string
	Privileged     *bool
	Description    *string
	Status         *string
}

// ErrTemplateInUse is returned when deleting a template that accounts
// were made from: it can only be disabled.
var ErrTemplateInUse = errors.New("accounts were made from the template")

// ErrTemplateDisabled is returned when applying a disabled template.
var ErrTemplateDisabled = errors.New("the template is disabled")

const templateColumns = `t.id, t.org_id, t.name, t.username, t.credential_type, t.privileged, t.description,
	t.secret_ref IS NOT NULL, t.secret_updated_at, t.status,
	(SELECT count(*) FROM accounts a WHERE a.org_id = t.org_id AND a.template_id = t.id),
	(SELECT count(*) FROM accounts a WHERE a.org_id = t.org_id AND a.template_id = t.id AND a.secret_from_template),
	t.created_at, t.updated_at`

func scanTemplate(row pgx.CollectableRow) (Template, error) {
	var t Template
	err := row.Scan(&t.ID, &t.OrgID, &t.Name, &t.Username, &t.CredentialType, &t.Privileged, &t.Description,
		&t.HasSecret, &t.SecretUpdatedAt, &t.Status, &t.Accounts, &t.Following, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

// TemplateSecretPath is where the secret of a template lives inside the KV
// mount.
func TemplateSecretPath(org, template uuid.UUID) string {
	return "orgs/" + org.String() + "/templates/" + template.String()
}

func getTemplate(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Template, error) {
	rows, err := tx.Query(ctx, "SELECT "+templateColumns+" FROM account_templates t WHERE t.org_id = $1 AND t.id = $2", org, id)
	if err != nil {
		return Template{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanTemplate)
}

// CreateTemplate creates an active template without a secret.
func (s *Store) CreateTemplate(ctx context.Context, org uuid.UUID, c TemplateCreate) (Template, error) {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.TrimSpace(c.Description)
	if c.Name == "" {
		c.Name = c.Username
	}
	if !validName(c.Name, 128, true) || !validUsername(c.Username) || !validTemplateCredentialType(c.CredentialType) || !validDescription(c.Description) {
		return Template{}, iam.ErrInvalid
	}
	var t Template
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		id := newID()
		if _, err := tx.Exec(ctx, `INSERT INTO account_templates (id, org_id, name, username, credential_type, privileged, description)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, id, org, c.Name, c.Username, c.CredentialType, c.Privileged, c.Description); err != nil {
			return err
		}
		var err error
		if t, err = getTemplate(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "account_template", "create", id, map[string]any{
			"name": t.Name, "username": t.Username, "credential_type": t.CredentialType, "privileged": t.Privileged})
	})
	return t, err
}

// GetTemplate returns one template of org.
func (s *Store) GetTemplate(ctx context.Context, org, id uuid.UUID) (Template, error) {
	var t Template
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		t, err = getTemplate(ctx, tx, org, id)
		return err
	})
	return t, err
}

// ListTemplates returns every template of org, by name.
func (s *Store) ListTemplates(ctx context.Context, org uuid.UUID) ([]Template, error) {
	var out []Template
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+templateColumns+" FROM account_templates t WHERE t.org_id = $1 ORDER BY lower(t.name), t.id LIMIT 1000", org)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanTemplate)
		return err
	})
	return out, err
}

// UpdateTemplate changes a template. Its credential type changes only
// while it has no secret, as for an account.
func (s *Store) UpdateTemplate(ctx context.Context, org, id uuid.UUID, up TemplateUpdate) (Template, error) {
	if up == (TemplateUpdate{}) || (up.CredentialType != nil && !validTemplateCredentialType(*up.CredentialType)) || (up.Status != nil && !validStatus(*up.Status)) {
		return Template{}, iam.ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !validName(v, 128, true) {
			return Template{}, iam.ErrInvalid
		}
		up.Name = &v
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Template{}, iam.ErrInvalid
		}
		up.Description = &v
	}
	var t Template
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var current string
		var hasSecret bool
		if err := tx.QueryRow(ctx, "SELECT credential_type, secret_ref IS NOT NULL FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE",
			org, id).Scan(&current, &hasSecret); err != nil {
			return err
		}
		if up.CredentialType != nil && current != *up.CredentialType {
			if hasSecret {
				return ErrHasSecret
			}
			// Followers keep the type they were made with and cannot change
			// it while they follow: a new type would leave them out of the
			// next shared secret.
			var followed bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM accounts WHERE org_id = $1 AND template_id = $2 AND secret_from_template)",
				org, id).Scan(&followed); err != nil {
				return err
			}
			if followed {
				return ErrTemplateInUse
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE account_templates SET
				name = COALESCE($3, name),
				credential_type = COALESCE($4, credential_type),
				privileged = COALESCE($5, privileged),
				description = COALESCE($6, description),
				status = COALESCE($7, status),
				updated_at = $8
			WHERE org_id = $1 AND id = $2`,
			org, id, up.Name, up.CredentialType, up.Privileged, up.Description, up.Status, now()); err != nil {
			return err
		}
		var err error
		if t, err = getTemplate(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "account_template", "update", id, map[string]any{"fields": fieldNames(map[string]bool{
			"name": up.Name != nil, "credential_type": up.CredentialType != nil, "privileged": up.Privileged != nil,
			"description": up.Description != nil, "status": up.Status != nil})})
	})
	return t, err
}

// DeleteTemplate deletes a template no account was made from
// (ErrTemplateInUse otherwise), with its secret. v may be nil when no
// secret store is configured: a template with a secret is then kept.
func (s *Store) DeleteTemplate(ctx context.Context, v Vault, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var name string
		var hasSecret bool
		if err := tx.QueryRow(ctx, "SELECT name, secret_ref IS NOT NULL FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE",
			org, id).Scan(&name, &hasSecret); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM accounts WHERE org_id = $1 AND template_id = $2)", org, id).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrTemplateInUse
		}
		if hasSecret && v == nil {
			return fmt.Errorf("%w: no secret store configured", ErrVaultUnavailable)
		}
		if err := changed(ctx, tx, org, "account_template", "delete", id, map[string]any{"name": name}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM account_templates WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return inUse(err)
		}
		if v == nil {
			return nil
		}
		// Destroyed before the commit, as for an account: a failed commit
		// leaves a template claiming a secret that no longer exists.
		if err := v.DestroyAll(ctx, TemplateSecretPath(org, id)); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		return nil
	})
}

// lockFollowers locks the accounts that use the template's secret, so no
// checkout wraps a version while it is replaced or destroyed.
func lockFollowers(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) error {
	rows, err := tx.Query(ctx, "SELECT 1 FROM accounts WHERE org_id = $1 AND template_id = $2 AND secret_from_template ORDER BY id FOR UPDATE", org, id)
	if err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}

// SetTemplateSecret stores sec as the template's secret and gives it to
// every account that follows the template, in one transaction: a new
// password reaches all of the template's assets at once.
func (s *Store) SetTemplateSecret(ctx context.Context, v Vault, org, id uuid.UUID, sec Secret) (Template, error) {
	path := TemplateSecretPath(org, id)
	var t Template
	err := s.vaultTx(ctx, org, func(tx pgx.Tx) error {
		var credentialType string
		if err := tx.QueryRow(ctx, "SELECT credential_type FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).
			Scan(&credentialType); err != nil {
			return err
		}
		data, err := sec.data(credentialType)
		if err != nil {
			return err
		}
		if err := lockFollowers(ctx, tx, org, id); err != nil {
			return err
		}
		vctx, cancel := vaultCtx(ctx)
		version, err := v.Write(vctx, path, data)
		cancel()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		ref, at := path+"@"+strconv.Itoa(version), now()
		if _, err := tx.Exec(ctx, `UPDATE account_templates SET secret_ref = $3, secret_updated_at = $4, updated_at = $4
			WHERE org_id = $1 AND id = $2`, org, id, ref, at); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE accounts SET secret_ref = $3, secret_updated_at = $4, updated_at = $4
			WHERE org_id = $1 AND template_id = $2 AND secret_from_template AND credential_type = $5`, org, id, ref, at, credentialType)
		if err != nil {
			return err
		}
		if t, err = getTemplate(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "account_template", "secret.set", id, map[string]any{
			"credential_type": credentialType, "version": version, "accounts": tag.RowsAffected()})
	})
	if err != nil {
		return Template{}, err
	}
	if err := s.destroyTemplateSuperseded(ctx, v, org, id); err != nil {
		s.log(ctx, "destroying superseded template secret versions failed", "template", id.String(), "error", err)
	}
	return t, nil
}

// destroyTemplateSuperseded destroys the versions older than the one the
// template records, under the template's and its followers' locks (see
// destroySuperseded).
func (s *Store) destroyTemplateSuperseded(ctx context.Context, v Vault, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var ref *string
		if err := tx.QueryRow(ctx, "SELECT secret_ref FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&ref); err != nil {
			return err
		}
		if err := lockFollowers(ctx, tx, org, id); err != nil {
			return err
		}
		if ref == nil {
			return nil
		}
		path, ver, ok := strings.Cut(*ref, "@")
		version, err := strconv.Atoi(ver)
		if !ok || err != nil || version < 1 || path != TemplateSecretPath(org, id) {
			return fmt.Errorf("unexpected secret_ref %q", *ref)
		}
		return v.DestroyBefore(ctx, path, version)
	})
}

// DeleteTemplateSecret destroys the template's secret. The accounts that
// followed it have no secret any more (they still follow the template and
// get its next secret).
func (s *Store) DeleteTemplateSecret(ctx context.Context, v Vault, org, id uuid.UUID) (Template, error) {
	var t Template
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var had bool
		if err := tx.QueryRow(ctx, "SELECT secret_ref IS NOT NULL FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).
			Scan(&had); err != nil {
			return err
		}
		if err := lockFollowers(ctx, tx, org, id); err != nil {
			return err
		}
		if err := v.DestroyAll(ctx, TemplateSecretPath(org, id)); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		at := now()
		if _, err := tx.Exec(ctx, `UPDATE account_templates SET secret_ref = NULL, secret_updated_at = NULL,
				updated_at = CASE WHEN secret_ref IS NULL THEN updated_at ELSE $3 END
			WHERE org_id = $1 AND id = $2`, org, id, at); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE accounts SET secret_ref = NULL, secret_updated_at = NULL, updated_at = $3
			WHERE org_id = $1 AND template_id = $2 AND secret_from_template AND secret_ref IS NOT NULL`, org, id, at)
		if err != nil {
			return err
		}
		if t, err = getTemplate(ctx, tx, org, id); err != nil {
			return err
		}
		if !had {
			return nil
		}
		return changed(ctx, tx, org, "account_template", "secret.delete", id, map[string]any{"accounts": tag.RowsAffected()})
	})
	return t, err
}

// Outcomes of applying a template to one asset.
const (
	ApplyCreated  = "created"  // a new account, following the template
	ApplyLinked   = "linked"   // an account of the same username, now made from the template
	ApplyAlready  = "already"  // the asset already has the template's account
	ApplyConflict = "conflict" // an account of the same username belongs to another template
)

// ApplyResult is the outcome for one asset.
type ApplyResult struct {
	AssetID   uuid.UUID
	AccountID uuid.UUID
	Outcome   string
}

// MaxApplyAssets bounds one application of a template.
const MaxApplyAssets = 1000

// ApplyTemplate gives the template's account to the assets named and to
// every asset under the nodes named (their sub-nodes included). On each
// asset: no account of that username, one is created and follows the
// template's secret; an account of that username made by hand is linked
// to the template, and follows its secret only if it has none of its own;
// one made from the template is left; one made from another template is
// reported as a conflict. Disabled assets are skipped.
func (s *Store) ApplyTemplate(ctx context.Context, org, id uuid.UUID, assets, nodes []uuid.UUID) ([]ApplyResult, error) {
	if len(assets)+len(nodes) == 0 {
		return nil, iam.ErrInvalid
	}
	var out []ApplyResult
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var t struct {
			username, credentialType, description, status string
			privileged                                    bool
			ref                                           *string
			at                                            *time.Time
		}
		if err := tx.QueryRow(ctx, `SELECT username, credential_type, description, status, privileged, secret_ref, secret_updated_at
			FROM account_templates WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).
			Scan(&t.username, &t.credentialType, &t.description, &t.status, &t.privileged, &t.ref, &t.at); err != nil {
			return err
		}
		if t.status != iam.StatusActive {
			return ErrTemplateDisabled
		}
		rows, err := tx.Query(ctx, `WITH RECURSIVE sub AS (
				SELECT n.id FROM nodes n WHERE n.org_id = $1 AND n.id = ANY($3)
				UNION SELECT n.id FROM nodes n JOIN sub ON n.parent_id = sub.id WHERE n.org_id = $1)
			SELECT a.id FROM assets a
			WHERE a.org_id = $1 AND a.status = 'active' AND (a.id = ANY($2) OR a.node_id IN (SELECT id FROM sub))
			ORDER BY a.id LIMIT $4 FOR UPDATE`, org, assets, nodes, MaxApplyAssets+1)
		if err != nil {
			return err
		}
		targets, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		if len(targets) > MaxApplyAssets {
			return iam.ErrInvalid
		}
		at := now()
		for _, asset := range targets {
			r := ApplyResult{AssetID: asset}
			var existing uuid.UUID
			var template *uuid.UUID
			var ownSecret bool
			err := tx.QueryRow(ctx, `SELECT id, template_id, secret_ref IS NOT NULL FROM accounts
				WHERE org_id = $1 AND asset_id = $2 AND username = $3 FOR UPDATE`, org, asset, t.username).Scan(&existing, &template, &ownSecret)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				a, err := CreateAccountTx(ctx, tx, org, asset, AccountCreate{
					Username: t.username, CredentialType: t.credentialType, Privileged: t.privileged, Description: t.description})
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE accounts SET template_id = $3, secret_from_template = true,
						secret_ref = $4, secret_updated_at = $5 WHERE org_id = $1 AND id = $2`, org, a.ID, id, t.ref, t.at); err != nil {
					return err
				}
				r.AccountID, r.Outcome = a.ID, ApplyCreated
			case err != nil:
				return err
			case template != nil && *template == id:
				r.AccountID, r.Outcome = existing, ApplyAlready
			case template != nil:
				r.AccountID, r.Outcome = existing, ApplyConflict
			default:
				// An account made by hand keeps its own secret; without one
				// it takes the template's, if its type matches.
				if _, err := tx.Exec(ctx, `UPDATE accounts SET template_id = $3,
						secret_from_template = (secret_ref IS NULL AND credential_type = $4),
						secret_ref = CASE WHEN secret_ref IS NULL AND credential_type = $4 THEN $5 ELSE secret_ref END,
						secret_updated_at = CASE WHEN secret_ref IS NULL AND credential_type = $4 THEN $6 ELSE secret_updated_at END,
						updated_at = $7
					WHERE org_id = $1 AND id = $2`, org, existing, id, t.credentialType, t.ref, t.at, at); err != nil {
					return err
				}
				r.AccountID, r.Outcome = existing, ApplyLinked
			}
			out = append(out, r)
		}
		counts := map[string]int{}
		for _, r := range out {
			counts[r.Outcome]++
		}
		return changed(ctx, tx, org, "account_template", "apply", id, map[string]any{
			"assets": len(out), "created": counts[ApplyCreated], "linked": counts[ApplyLinked],
			"already": counts[ApplyAlready], "conflicts": counts[ApplyConflict]})
	})
	return out, err
}

// AccountFilter narrows ListOrgAccounts.
type AccountFilter struct {
	Q        string // username or asset name, case-insensitive substring
	NodeID   uuid.UUID
	Template uuid.UUID
}

// OrgAccount is an account with the name of its asset, for the
// organization-wide list.
type OrgAccount struct {
	Account
	AssetName string
}

const orgAccountColumns = `c.id, c.org_id, c.asset_id, c.username, c.credential_type, c.privileged, c.description,
	c.secret_ref IS NOT NULL, c.secret_updated_at, coalesce(c.template_id, '00000000-0000-0000-0000-000000000000'), c.secret_from_template,
	c.status, c.created_at, c.updated_at, s.name`

// ListOrgAccounts returns one page of the organization's accounts, every
// asset together, ordered by ID. A node includes its sub-nodes.
func (s *Store) ListOrgAccounts(ctx context.Context, org uuid.UUID, f AccountFilter, p iam.Page) ([]OrgAccount, string, error) {
	limit := limitOf(p)
	var out []OrgAccount
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		q := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(strings.TrimSpace(f.Q))) + "%"
		rows, err := tx.Query(ctx, `WITH RECURSIVE sub AS (
				SELECT n.id FROM nodes n WHERE n.org_id = $1 AND n.id = $3
				UNION SELECT n.id FROM nodes n JOIN sub ON n.parent_id = sub.id WHERE n.org_id = $1)
			SELECT `+orgAccountColumns+` FROM accounts c JOIN assets s ON s.org_id = c.org_id AND s.id = c.asset_id
			WHERE c.org_id = $1 AND c.id > $2
				AND ($3 = '00000000-0000-0000-0000-000000000000'::uuid OR s.node_id IN (SELECT id FROM sub))
				AND ($4 = '00000000-0000-0000-0000-000000000000'::uuid OR c.template_id = $4)
				AND ($5 = '%%' OR lower(c.username) LIKE $5 OR lower(s.name) LIKE $5)
			ORDER BY c.id LIMIT $6`, org, p.After, f.NodeID, f.Template, q, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrgAccount, error) {
			var a OrgAccount
			err := row.Scan(&a.ID, &a.OrgID, &a.AssetID, &a.Username, &a.CredentialType, &a.Privileged, &a.Description,
				&a.HasSecret, &a.SecretUpdatedAt, &a.TemplateID, &a.SecretFromTemplate, &a.Status, &a.CreatedAt, &a.UpdatedAt, &a.AssetName)
			return a, err
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(a OrgAccount) uuid.UUID { return a.ID })
	return out, next, nil
}
