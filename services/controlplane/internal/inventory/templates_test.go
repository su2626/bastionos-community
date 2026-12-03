// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestTemplates(t *testing.T) {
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
	web, err := s.CreateNode(ctx, org, prod.ID, "web")
	if err != nil {
		t.Fatal(err)
	}
	asset := func(name string, node uuid.UUID) Asset {
		t.Helper()
		a, err := s.CreateAsset(ctx, org, AssetCreate{Name: name, Address: name + ".lan", Platform: "linux", NodeID: node})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	web1, web2, db1, lab := asset("web-01", web.ID), asset("web-02", web.ID), asset("db-01", prod.ID), asset("lab", uuid.Nil)
	off := asset("old", web.ID)
	if _, err := s.UpdateAsset(ctx, org, off.ID, AssetUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	// db-01 already has a nimda of its own, with its own secret; lab has
	// one without a secret.
	ownNimda, err := s.CreateAccount(ctx, org, db1.ID, AccountCreate{Username: "nimda", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSecret(ctx, v, org, ownNimda.ID, Secret{Password: "db own"}); err != nil {
		t.Fatal(err)
	}
	labNimda, err := s.CreateAccount(ctx, org, lab.ID, AccountCreate{Username: "nimda", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}

	nimda, err := s.CreateTemplate(ctx, org, TemplateCreate{Username: "nimda", CredentialType: CredentialPassword, Privileged: true})
	if err != nil || nimda.Name != "nimda" {
		t.Fatalf("create: %+v %v", nimda, err)
	}
	if _, err := s.CreateTemplate(ctx, org, TemplateCreate{Name: "NIMDA", Username: "x", CredentialType: CredentialPassword}); !errors.Is(err, iam.ErrConflict) {
		t.Errorf("same name: %v", err)
	}
	if _, err := s.CreateTemplate(ctx, org, TemplateCreate{Username: "bad name", CredentialType: CredentialPassword}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("bad username: %v", err)
	}
	if _, err := s.SetTemplateSecret(ctx, v, org, nimda.ID, Secret{Password: "first"}); err != nil {
		t.Fatal(err)
	}

	// Applied to the prod node: web-01, web-02 (sub-node) and db-01, not
	// the disabled asset; then to lab by name.
	res, err := s.ApplyTemplate(ctx, org, nimda.ID, nil, []uuid.UUID{prod.ID})
	if err != nil {
		t.Fatal(err)
	}
	outcome := map[uuid.UUID]string{}
	account := map[uuid.UUID]uuid.UUID{}
	for _, r := range res {
		outcome[r.AssetID], account[r.AssetID] = r.Outcome, r.AccountID
	}
	if len(res) != 3 || outcome[web1.ID] != ApplyCreated || outcome[web2.ID] != ApplyCreated || outcome[db1.ID] != ApplyLinked {
		t.Fatalf("apply to prod: %+v", res)
	}
	if res, err = s.ApplyTemplate(ctx, org, nimda.ID, []uuid.UUID{lab.ID, web1.ID}, nil); err != nil || len(res) != 2 {
		t.Fatalf("apply to lab: %+v %v", res, err)
	}
	for _, r := range res {
		if want := map[uuid.UUID]string{lab.ID: ApplyLinked, web1.ID: ApplyAlready}[r.AssetID]; r.Outcome != want {
			t.Errorf("%s: %s, want %s", r.AssetID, r.Outcome, want)
		}
	}

	// The new accounts and lab's (no secret) follow the template; db-01
	// keeps its own secret.
	check := func(id uuid.UUID, follows bool, path string, version int) {
		t.Helper()
		a, err := s.GetAccount(ctx, org, id)
		if err != nil || a.TemplateID != nimda.ID || a.SecretFromTemplate != follows {
			t.Fatalf("account %s: %+v %v", id, a, err)
		}
		w, c, err := s.CheckoutSecret(ctx, v, org, id)
		if err != nil || w.Path != path || w.Version != version || (c.Template == nimda.ID) != follows {
			t.Fatalf("checkout %s: %+v %+v %v", id, w, c, err)
		}
	}
	tpath := TemplateSecretPath(org, nimda.ID)
	check(account[web1.ID], true, tpath, 1)
	check(account[web2.ID], true, tpath, 1)
	check(labNimda.ID, true, tpath, 1)
	check(ownNimda.ID, false, SecretPath(org, ownNimda.ID), 1)

	// One new password reaches every follower; the old version is gone.
	tpl, err := s.SetTemplateSecret(ctx, v, org, nimda.ID, Secret{Password: "second"})
	if err != nil || tpl.Accounts != 4 || tpl.Following != 3 || !tpl.HasSecret {
		t.Fatalf("second secret: %+v %v", tpl, err)
	}
	check(account[web2.ID], true, tpath, 2)
	if got := v.live(tpath); !slices.Equal(got, []int{2}) {
		t.Errorf("live versions %v", got)
	}
	// A follower's credential type is the template's.
	if _, err := s.UpdateAccount(ctx, org, labNimda.ID, AccountUpdate{CredentialType: ptr(CredentialSSHKey)}); !errors.Is(err, ErrHasSecret) {
		t.Errorf("type of a follower: %v", err)
	}

	// web-02 gets a secret of its own and stops following; deleting it
	// destroys nothing of the template's.
	if _, err := s.SetSecret(ctx, v, org, account[web2.ID], Secret{Password: "web2 own"}); err != nil {
		t.Fatal(err)
	}
	check(account[web2.ID], false, SecretPath(org, account[web2.ID]), 1)
	if _, err := s.DeleteSecret(ctx, v, org, account[web2.ID]); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.GetAccount(ctx, org, account[web2.ID]); a.HasSecret || a.SecretFromTemplate {
		t.Errorf("after delete: %+v", a)
	}
	// Removing the secret of web-01 (a follower) leaves the template's.
	if _, err := s.DeleteSecret(ctx, v, org, account[web1.ID]); err != nil {
		t.Fatal(err)
	}
	if got := v.live(tpath); !slices.Equal(got, []int{2}) {
		t.Errorf("template secret after a follower's delete: %v", got)
	}

	// Organization-wide list, by node, template and text.
	list := func(f AccountFilter) []string {
		t.Helper()
		out, _, err := s.ListOrgAccounts(ctx, org, f, iam.Page{})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, a := range out {
			names = append(names, a.AssetName+":"+a.Username)
		}
		slices.Sort(names)
		return names
	}
	if got := list(AccountFilter{NodeID: web.ID}); !slices.Equal(got, []string{"web-01:nimda", "web-02:nimda"}) {
		t.Errorf("by node: %v", got)
	}
	if got := list(AccountFilter{Template: nimda.ID, Q: "LAB"}); !slices.Equal(got, []string{"lab:nimda"}) {
		t.Errorf("by template and text: %v", got)
	}
	if got := list(AccountFilter{Q: "%"}); len(got) != 0 {
		t.Errorf("wildcard taken literally: %v", got)
	}

	// Removing the template's secret leaves followers without one.
	if _, err := s.DeleteTemplateSecret(ctx, v, org, nimda.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CheckoutSecret(ctx, v, org, labNimda.ID); !errors.Is(err, ErrNoSecret) {
		t.Errorf("follower after the template secret is gone: %v", err)
	}

	// Without a secret, the type still cannot change under its followers.
	if _, err := s.UpdateTemplate(ctx, org, nimda.ID, TemplateUpdate{CredentialType: ptr(CredentialSSHKey)}); !errors.Is(err, ErrTemplateInUse) {
		t.Errorf("type under followers: %v", err)
	}

	// Used templates are only disabled; a disabled one is not applied.
	if err := s.DeleteTemplate(ctx, v, org, nimda.ID); !errors.Is(err, ErrTemplateInUse) {
		t.Errorf("delete used: %v", err)
	}
	if _, err := s.UpdateTemplate(ctx, org, nimda.ID, TemplateUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyTemplate(ctx, org, nimda.ID, []uuid.UUID{lab.ID}, nil); !errors.Is(err, ErrTemplateDisabled) {
		t.Errorf("apply disabled: %v", err)
	}
	app, err := s.CreateTemplate(ctx, org, TemplateCreate{Username: "app", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	// Unused and without a secret, its type may change.
	if _, err := s.UpdateTemplate(ctx, org, app.ID, TemplateUpdate{CredentialType: ptr(CredentialSSHKey)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTemplate(ctx, org, app.ID, TemplateUpdate{CredentialType: ptr(CredentialPassword)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTemplateSecret(ctx, v, org, app.ID, Secret{Password: "app"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTemplate(ctx, v, org, app.ID); err != nil {
		t.Fatal(err)
	}
	if got := v.live(TemplateSecretPath(org, app.ID)); len(got) != 0 {
		t.Errorf("deleted template secret: %v", got)
	}

	// Another organization sees nothing and applies nothing.
	if _, err := s.GetTemplate(ctx, beta.ID, nimda.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org get: %v", err)
	}
	if _, err := s.ApplyTemplate(ctx, beta.ID, nimda.ID, []uuid.UUID{lab.ID}, nil); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org apply: %v", err)
	}
}
