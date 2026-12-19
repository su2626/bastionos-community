// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// Read returns a version that still holds data.
func (v *memVault) Read(_ context.Context, path string, version int) (map[string]any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return nil, errVault
	}
	if version < 1 || version > len(v.versions[path]) || v.versions[path][version-1] == nil {
		return nil, errors.New("not found")
	}
	return v.versions[path][version-1], nil
}

func TestExportAccountSecrets(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	v := newMemVault()
	org := acme.ID
	prod, err := s.CreateNode(ctx, org, uuid.Nil, "prod")
	if err != nil {
		t.Fatal(err)
	}
	web, err := s.CreateAsset(ctx, org, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux", NodeID: prod.ID})
	if err != nil {
		t.Fatal(err)
	}
	lab, err := s.CreateAsset(ctx, org, AssetCreate{Name: "lab", Address: "10.0.0.2", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.CreateAccount(ctx, org, web.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword, Privileged: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSecret(ctx, v, org, root.ID, Secret{Password: "first"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSecret(ctx, v, org, root.ID, Secret{Password: "=current"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAccount(ctx, org, web.ID, AccountCreate{Username: "deploy", CredentialType: CredentialPassword}); err != nil {
		t.Fatal(err)
	}
	// An account following a reusable account exports the template's secret.
	tpl, err := s.CreateTemplate(ctx, org, TemplateCreate{Username: "nimda", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTemplateSecret(ctx, v, org, tpl.ID, Secret{Password: "shared"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyTemplate(ctx, org, tpl.ID, []uuid.UUID{lab.ID}, nil); err != nil {
		t.Fatal(err)
	}

	type got struct{ asset, user, password string }
	export := func(o uuid.UUID, f AccountExportFilter) ([]got, []ExportedAccount, error) {
		var out []got
		var all []ExportedAccount
		_, err := s.ExportAccountSecrets(ctx, v, o, f, nil, "totp", func(a ExportedAccount) error {
			out = append(out, got{a.AssetName, a.Username, a.Secret.Password})
			all = append(all, a)
			return nil
		})
		return out, all, err
	}
	rows, all, err := export(org, AccountExportFilter{})
	if err != nil {
		t.Fatal(err)
	}
	want := []got{{"lab", "nimda", "shared"}, {"web-01", "deploy", ""}, {"web-01", "root", "=current"}}
	if !slices.Equal(rows, want) {
		t.Errorf("export %v, want %v", rows, want)
	}
	if !all[0].FromTemplate || all[2].FromTemplate || !all[2].Privileged || all[2].SecretUpdatedAt == nil {
		t.Errorf("details %+v", all)
	}
	if rows, _, err = export(org, AccountExportFilter{Node: prod.ID}); err != nil || len(rows) != 2 {
		t.Errorf("node %v %v", rows, err)
	}
	if rows, _, err = export(org, AccountExportFilter{Asset: lab.ID}); err != nil || len(rows) != 1 {
		t.Errorf("asset %v %v", rows, err)
	}
	// Another organization sees none of them.
	if rows, _, err = export(beta.ID, AccountExportFilter{}); err != nil || len(rows) != 0 {
		t.Errorf("beta %v %v", rows, err)
	}

	// The export is recorded before any secret is read: a vault down
	// fails it, and the record stays.
	v.fail = true
	if _, _, err := export(org, AccountExportFilter{}); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("vault down: %v", err)
	}
	v.fail = false
	var n int
	if err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id = $1 AND convert_from(envelope, 'UTF8')::jsonb->'data'->>'action' = 'secrets.export'`, org).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("%d export events, want 4", n)
	}
}
