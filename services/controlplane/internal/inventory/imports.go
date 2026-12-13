// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Assets a premium module imports (ADR-0078). Each one is linked to the
// module and to its item's key in the source: importing the item again
// updates the asset instead of creating another.

// MaxImportKeys is the most keys ModuleAssets reads at once.
const MaxImportKeys = 100

// validExternalKey accepts 1 to 300 bytes without control characters.
func validExternalKey(k string) bool {
	return k != "" && len(k) <= 300 && !strings.ContainsFunc(k, unicode.IsControl)
}

// ImportAsset creates the asset of a module's item, or updates the asset
// imported from it before. An update follows the source for the name,
// the address and the description only; the node, platform, protocols,
// tags, zone and status stay as administrators left them. created tells
// which it was.
func (s *Store) ImportAsset(ctx context.Context, org uuid.UUID, module, key string, c AssetCreate) (a Asset, created bool, err error) {
	if !validExternalKey(key) {
		return Asset{}, false, iam.ErrInvalid
	}
	more := map[string]any{"module": module, "external_key": key}
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		// Two imports of one item wait for each other: the second one
		// finds the link the first one made.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('bastionos:module-asset:' || $1::text || '/' || $2 || '/' || $3))",
			org, module, key); err != nil {
			return err
		}
		var id uuid.UUID
		err := tx.QueryRow(ctx, "SELECT asset_id FROM module_assets WHERE org_id = $1 AND module = $2 AND external_key = $3",
			org, module, key).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			// Asked for a new asset only, in this transaction: an update
			// of an imported asset is never refused.
			if err := s.AdmitTx(ctx, tx); err != nil {
				return err
			}
			if a, err = createAssetTx(ctx, tx, org, c, more); err != nil {
				return err
			}
			created = true
			_, err = tx.Exec(ctx, "INSERT INTO module_assets (org_id, module, external_key, asset_id) VALUES ($1, $2, $3, $4)",
				org, module, key, a.ID)
			return mapError(err)
		} else if err != nil {
			return err
		}
		a, err = refreshImportedTx(ctx, tx, org, id, c, more)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE module_assets SET updated_at = now() WHERE org_id = $1 AND module = $2 AND external_key = $3",
			org, module, key)
		return err
	})
	if err != nil {
		return Asset{}, false, err
	}
	return a, created, nil
}

// refreshImportedTx sets the name, address and description of an imported
// asset to the source's, when they differ.
func refreshImportedTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, c AssetCreate, more map[string]any) (Asset, error) {
	name := strings.TrimSpace(c.Name)
	description := strings.TrimSpace(c.Description)
	address, ok := normalizeAddress(c.Address)
	if !ok || !validName(name, 200, true) || !validDescription(description) {
		return Asset{}, iam.ErrInvalid
	}
	var locked bool
	if err := tx.QueryRow(ctx, "SELECT true FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&locked); err != nil {
		return Asset{}, mapError(err)
	}
	cur, err := getAsset(ctx, tx, org, id)
	if err != nil {
		return Asset{}, mapError(err)
	}
	fields := map[string]bool{"name": cur.Name != name, "address": cur.Address != address, "description": cur.Description != description}
	if !fields["name"] && !fields["address"] && !fields["description"] {
		return cur, nil
	}
	if _, err := tx.Exec(ctx, "UPDATE assets SET name = $3, address = $4, description = $5, updated_at = $6 WHERE org_id = $1 AND id = $2",
		org, id, name, address, description, now()); err != nil {
		return Asset{}, mapError(err)
	}
	a, err := getAsset(ctx, tx, org, id)
	if err != nil {
		return Asset{}, mapError(err)
	}
	extra := map[string]any{"fields": fieldNames(fields)}
	for k, v := range more {
		extra[k] = v
	}
	return a, changed(ctx, tx, org, "asset", "update", id, extra)
}

// ModuleAsset is the asset imported from one item of a module.
type ModuleAsset struct {
	Key     string
	AssetID uuid.UUID
	Name    string
	Status  string
}

// ModuleAssets returns the assets imported from the items of keys, those
// that still exist, in no particular order.
func (s *Store) ModuleAssets(ctx context.Context, org uuid.UUID, module string, keys []string) ([]ModuleAsset, error) {
	if len(keys) > MaxImportKeys {
		return nil, iam.ErrInvalid
	}
	for _, k := range keys {
		if !validExternalKey(k) {
			return nil, iam.ErrInvalid
		}
	}
	var out []ModuleAsset
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT m.external_key, a.id, a.name, a.status FROM module_assets m
			JOIN assets a ON a.org_id = m.org_id AND a.id = m.asset_id
			WHERE m.org_id = $1 AND m.module = $2 AND m.external_key = ANY($3::text[])`, org, module, keys)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ModuleAsset, error) {
			var m ModuleAsset
			return m, row.Scan(&m.Key, &m.AssetID, &m.Name, &m.Status)
		})
		return err
	})
	return out, err
}

// MaxNameLookup is the most names NamesTaken reads at once.
const MaxNameLookup = 500

// NamesTaken returns, by lower-cased name, the assets of org that carry
// one of names (names are unique regardless of case).
func (s *Store) NamesTaken(ctx context.Context, org uuid.UUID, names []string) (map[string]uuid.UUID, error) {
	if len(names) > MaxNameLookup {
		return nil, iam.ErrInvalid
	}
	lower := make([]string, 0, len(names))
	for _, n := range names {
		lower = append(lower, strings.ToLower(strings.TrimSpace(n)))
	}
	out := map[string]uuid.UUID{}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT lower(name), id FROM assets WHERE org_id = $1 AND lower(name) = ANY($2::text[])", org, lower)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			var id uuid.UUID
			if err := rows.Scan(&n, &id); err != nil {
				return err
			}
			out[n] = id
		}
		return rows.Err()
	})
	return out, err
}

// HypervisorRead records that the caller read a hypervisor to import its
// machines (ADR-0121): its kind and host, how many machines it listed, or
// the code of the failure. Never the credential.
func (s *Store) HypervisorRead(ctx context.Context, org uuid.UUID, kind, host string, machines int, code string) error {
	data := audit.Change("hypervisor_import", "read", host, map[string]any{"kind": kind, "host": host, "machines": machines})
	outcome := audit.Success
	if code != "" {
		data["code"], outcome = code, audit.Failure
	}
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Outcome: outcome,
			Target: map[string]string{"hypervisor": host}, Data: data})
	})
}
