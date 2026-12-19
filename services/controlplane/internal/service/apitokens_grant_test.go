// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// An API token is not a way to an account that holds more than the token:
// it sets nobody's password and gives no administration role, directly or
// by a group (ADR-0141).
func TestAPITokensGrantNothingBeyond(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	carol := a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	root, as := a.login("root"), a.login("alice")
	org := "/api/v1/orgs/" + acme.ID.String()
	password := `{"password":"a password long enough for the policy"}`

	// The full token of an organization administrator makes a member,
	// but neither their password nor an administrator of them.
	full := newToken(t, as, `{"name":"terraform","preset":"full","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, org+"/members", `{"username":"mallory","display_name":"Mallory"}`),
		http.StatusCreated, "")
	mallory, err := a.iam.GetUserByUsername(ctx, "mallory")
	if err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(full.Secret, http.MethodPut, org+"/members/"+mallory.ID.String()+"/password", password),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, org+"/role-bindings", `{"role":"org_admin","user_id":"`+mallory.ID.String()+`"}`),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	// A role within what the token holds is still bound.
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, org+"/role-bindings", `{"role":"org_auditor","user_id":"`+mallory.ID.String()+`"}`),
		http.StatusCreated, "")
	// A narrower token binds no role wider than itself.
	roles := newToken(t, as, `{"name":"roles","preset":"custom","permissions":["roles:read","roles:write","members:read"],"expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(roles.Secret, http.MethodPost, org+"/role-bindings", `{"role":"org_operator","user_id":"`+bob.ID.String()+`"}`),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")

	// Nor by a group that holds the role.
	admins, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "admins"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.authz.Bind(ctx, acme.ID, authz.RoleOrgAdmin, uuid.Nil, admins.ID, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	member := org + "/groups/" + admins.ID.String() + "/members/" + bob.ID.String()
	expectStatus(t, a.withToken(full.Secret, http.MethodPut, member, ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")

	// The identities token of an installation administrator does not set
	// the password of an organization's administrator.
	ids := newToken(t, root, `{"name":"iam","preset":"identities_manage","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(ids.Secret, http.MethodPut, org+"/members/"+carol.ID.String()+"/password", password),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	a.login("carol") // her password is the one she had

	// The console keeps all of it.
	expect(t, as.do(http.MethodPut, member, ""), http.StatusNoContent, "")
	expect(t, as.do(http.MethodPost, org+"/role-bindings", `{"role":"org_admin","user_id":"`+mallory.ID.String()+`"}`), http.StatusCreated, "")
	expect(t, as.do(http.MethodPut, org+"/members/"+mallory.ID.String()+"/password", password), http.StatusNoContent, "")
}
