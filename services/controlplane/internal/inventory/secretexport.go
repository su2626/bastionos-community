// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// The export of accounts with their secrets (ADR-0132): the one place
// where the control plane reads account secrets itself. It is asked by
// a member holding secrets:export, recorded before any secret is read,
// and handed to the caller encrypted with a passphrase they choose.

// SecretReader reads one version of a secret of the KV mount.
type SecretReader interface {
	Read(ctx context.Context, path string, version int) (map[string]any, error)
}

// MaxExportAccounts is the most accounts one export holds.
const MaxExportAccounts = 5000

// maxExportIDsAudited is the most account IDs the export's audit event
// lists.
const maxExportIDsAudited = 500

// ErrTooManyAccounts is returned when an export would hold more than
// MaxExportAccounts accounts.
var ErrTooManyAccounts = errors.New("too many accounts")

// AccountExportFilter narrows an export: the accounts of the assets in a
// node (and below it), or of one asset. Zero values do not filter.
type AccountExportFilter struct {
	Node  uuid.UUID
	Asset uuid.UUID
}

// ExportedAccount is one account of an export, with its secret.
type ExportedAccount struct {
	AssetName      string
	Address        string
	Platform       string
	Username       string
	CredentialType string
	Privileged     bool
	Status         string
	Description    string
	// FromTemplate is true when the secret is the reusable account's.
	FromTemplate    bool
	SecretUpdatedAt *time.Time
	Secret          Secret // empty when the account has none
}

type exportRow struct {
	ExportedAccount
	id           uuid.UUID
	ref          *string
	template     *uuid.UUID
	fromTemplate bool
}

// ExportProof is the second factor the exporter gave, checked but not yet
// recorded as used (an mfa.Proof): it is committed with the audit event,
// so that a code confirms one export only.
type ExportProof interface {
	Commit(ctx context.Context, tx pgx.Tx) error
}

// ExportAccountSecrets reads the accounts of org that f keeps, in the
// order of their assets' names then their usernames, records the export
// (its filters and the accounts it holds) and then reads each secret, in
// the version the account records, and hands each account to fn. A
// secret that cannot be read stops the export: a partial file would
// look complete. Authorization is the caller's; proof, when
// given, is recorded as used with the event, method in it.
func (s *Store) ExportAccountSecrets(ctx context.Context, r SecretReader, org uuid.UUID, f AccountExportFilter, proof ExportProof, method string,
	fn func(ExportedAccount) error) (int, error) {
	var rows []exportRow
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		q, err := tx.Query(ctx, `WITH RECURSIVE sub AS (
				SELECT n.id FROM nodes n WHERE n.org_id = $1 AND n.id = $2::uuid
				UNION SELECT n.id FROM nodes n JOIN sub ON n.parent_id = sub.id WHERE n.org_id = $1)
			SELECT c.id, a.name, a.address, a.platform, c.username, c.credential_type, c.privileged, c.status, c.description,
				c.secret_ref, c.template_id, c.secret_from_template, c.secret_updated_at
			FROM accounts c JOIN assets a ON a.org_id = c.org_id AND a.id = c.asset_id
			WHERE c.org_id = $1
			  AND ($2::uuid IS NULL OR a.node_id IN (SELECT id FROM sub))
			  AND ($3::uuid IS NULL OR a.id = $3)
			ORDER BY lower(a.name), c.username LIMIT $4`, org, nullID(f.Node), nullID(f.Asset), MaxExportAccounts+1)
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(q, func(row pgx.CollectableRow) (exportRow, error) {
			var e exportRow
			return e, row.Scan(&e.id, &e.AssetName, &e.Address, &e.Platform, &e.Username, &e.CredentialType, &e.Privileged,
				&e.Status, &e.Description, &e.ref, &e.template, &e.fromTemplate, &e.SecretUpdatedAt)
		})
		if err != nil {
			return err
		}
		if len(rows) > MaxExportAccounts {
			return ErrTooManyAccounts
		}
		ids := make([]string, 0, len(rows))
		withSecret := 0
		for _, e := range rows {
			ids = append(ids, e.id.String())
			if e.ref != nil {
				withSecret++
			}
		}
		filters := map[string]any{}
		if f.Node != uuid.Nil {
			filters["node_id"] = f.Node.String()
		}
		if f.Asset != uuid.Nil {
			filters["asset_id"] = f.Asset.String()
		}
		if proof != nil {
			if err := proof.Commit(ctx, tx); err != nil {
				return err
			}
		}
		extra := map[string]any{"filters": filters, "accounts": len(rows), "with_secret": withSecret, "second_factor": method}
		// The IDs while they fit in an event (64 KiB); a larger export is
		// told by its filters.
		if len(ids) <= maxExportIDsAudited {
			extra["account_ids"] = ids
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
			Target: map[string]string{"organization_id": org.String()},
			Data:   audit.Change("accounts", "secrets.export", org, extra)})
	})
	if err != nil {
		return 0, err
	}
	for i, e := range rows {
		if e.ref != nil {
			path, version, err := parseSecretRef(*e.ref, org, e.id, e.template, e.fromTemplate)
			if err != nil {
				return i, err
			}
			vctx, cancel := vaultCtx(ctx)
			data, err := r.Read(vctx, path, version)
			cancel()
			if err != nil {
				return i, fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
			}
			str := func(k string) string { v, _ := data[k].(string); return v }
			e.Secret = Secret{Password: str("password"), PrivateKey: str("private_key"), Passphrase: str("passphrase"),
				Token: str("token"), CACertificate: str("ca_certificate")}
			e.FromTemplate = e.fromTemplate
		}
		if err := fn(e.ExportedAccount); err != nil {
			return i, err
		}
	}
	return len(rows), nil
}
