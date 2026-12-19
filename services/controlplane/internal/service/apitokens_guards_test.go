// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// A token does not give its own user access, and does not replace the
// secret of an account (ADR-0141); the console session still does both.
func TestAPITokenGuards(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	as := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	policies := base + "/access-policies"
	a.srv.Vault = &recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}

	rec := as.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = as.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	admins, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "admins"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, admins.ID, alice.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	ops, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}

	policy := func(name, subjects string) string {
		return `{"name":"` + name + `","effect":"allow","subjects":{` + subjects + `},"targets":{"assets":["` + asset.String() + `"]}}`
	}
	self := `"users":["` + alice.ID.String() + `"]`
	other := `"users":["` + bob.ID.String() + `"]`
	ownGroup := `"groups":["` + admins.ID.String() + `"]`
	otherGroup := `"groups":["` + ops.ID.String() + `"]`

	// Access policies: not for the token's user, alone, among others or
	// through a group of theirs; for anyone else, as before.
	access := newToken(t, as, `{"name":"rules","preset":"access_manage","expires_at":"`+in(7)+`"}`)
	for name, subjects := range map[string]string{
		"self": self, "self-among": `"users":["` + bob.ID.String() + `","` + alice.ID.String() + `"]`, "own-group": ownGroup,
	} {
		expectStatus(t, a.withToken(access.Secret, http.MethodPost, policies, policy(name, subjects)), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	}
	res := a.do(nil, http.MethodPost, policies, policy("bob", other), map[string]string{"Authorization": "Bearer " + access.Secret})
	expect(t, res, http.StatusCreated, "")
	forBob := decodeID(t, res.Body.String())
	expectStatus(t, a.withToken(access.Secret, http.MethodPost, policies, policy("ops", otherGroup)), http.StatusCreated, "")
	// Nor by replacing a policy made for someone else.
	expectStatus(t, a.withToken(access.Secret, http.MethodPut, policies+"/"+forBob.String(), policy("bob", self)), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(access.Secret, http.MethodPut, policies+"/"+forBob.String(), policy("bob", ownGroup)), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(access.Secret, http.MethodPut, policies+"/"+forBob.String(), policy("bob-2", other)), http.StatusOK, "")
	// A policy that applies to the token's user is not the token's to
	// change or delete; the console session writes it.
	rec = as.do(http.MethodPost, policies, policy("alice", self))
	expect(t, rec, http.StatusCreated, "")
	forAlice := decodeID(t, rec.Body.String())
	expectStatus(t, a.withToken(access.Secret, http.MethodPut, policies+"/"+forAlice.String(), policy("alice", other)), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(access.Secret, http.MethodDelete, policies+"/"+forAlice.String(), ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(access.Secret, http.MethodDelete, policies+"/"+forBob.String(), ""), http.StatusNoContent, "")
	expect(t, as.do(http.MethodDelete, policies+"/"+forAlice.String(), ""), http.StatusNoContent, "")

	// Secrets: a token stores the first secret of an account, and neither
	// replaces nor removes one.
	inv := newToken(t, as, `{"name":"cmdb","preset":"inventory_manage","expires_at":"`+in(7)+`"}`)
	secret := base + "/accounts/" + account.String() + "/secret"
	expectStatus(t, a.withToken(inv.Secret, http.MethodPut, secret, `{"password":"first secret"}`), http.StatusNoContent, "")
	expectStatus(t, a.withToken(inv.Secret, http.MethodPut, secret, `{"password":"known to the token"}`), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(inv.Secret, http.MethodDelete, secret, ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expect(t, as.do(http.MethodPut, secret, `{"password":"set in the console"}`), http.StatusNoContent, "")
	expect(t, as.do(http.MethodDelete, secret, ""), http.StatusNoContent, "")

	// The same for a reusable account, whose secret reaches every account
	// that follows it.
	rec = as.do(http.MethodPost, base+"/account-templates", `{"name":"nimda","username":"nimda","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	tpl := base + "/account-templates/" + decodeID(t, rec.Body.String()).String() + "/secret"
	expectStatus(t, a.withToken(inv.Secret, http.MethodPut, tpl, `{"password":"first secret"}`), http.StatusNoContent, "")
	expectStatus(t, a.withToken(inv.Secret, http.MethodPut, tpl, `{"password":"known to the token"}`), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(inv.Secret, http.MethodDelete, tpl, ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expect(t, as.do(http.MethodPut, tpl, `{"password":"set in the console"}`), http.StatusNoContent, "")
}
