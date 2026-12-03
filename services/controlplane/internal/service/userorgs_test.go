// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestUserOrganizationsAndSearch: one account in several organizations,
// with a role of its own in each, found by a search among all users.
func TestUserOrganizationsAndSearch(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice.martin", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	a.user(beta.ID, "boss", authz.RoleOrgAdmin)
	root := a.login("root")

	// Root adds Alice to beta, as an auditor through a group there.
	expect(t, root.do(http.MethodPut, "/api/v1/orgs/"+beta.ID.String()+"/members/"+alice.ID.String(), ""), http.StatusNoContent, "")
	rec := root.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/groups", `{"name":"auditors"}`)
	expect(t, rec, http.StatusCreated, "")
	var g struct {
		ID uuid.UUID `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &g)
	expect(t, root.do(http.MethodPut, "/api/v1/orgs/"+beta.ID.String()+"/groups/"+g.ID.String()+"/members/"+alice.ID.String(), ""), http.StatusNoContent, "")
	expect(t, root.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/role-bindings", `{"role":"org_auditor","group_id":"`+g.ID.String()+`"}`), http.StatusCreated, "")

	rec = root.do(http.MethodGet, "/api/v1/users/"+alice.ID.String()+"/organizations", "")
	expect(t, rec, http.StatusOK, "")
	var list struct {
		Items []struct {
			Organization struct {
				Slug string `json:"slug"`
			} `json:"organization"`
			Roles      []string `json:"roles"`
			GroupRoles []string `json:"group_roles"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 || list.Items[0].Organization.Slug != "acme" || list.Items[1].Organization.Slug != "beta" {
		t.Fatalf("organizations: %s", rec.Body)
	}
	if got := list.Items[0]; len(got.Roles) != 1 || got.Roles[0] != "org_admin" || len(got.GroupRoles) != 0 {
		t.Errorf("acme roles: %+v", got)
	}
	if got := list.Items[1]; len(got.Roles) != 0 || len(got.GroupRoles) != 1 || got.GroupRoles[0] != "org_auditor" {
		t.Errorf("beta roles: %+v", got)
	}

	// Search: part of the username, any case; pattern characters are literal.
	rec = root.do(http.MethodGet, "/api/v1/users?q=MARTIN", "")
	expect(t, rec, http.StatusOK, "")
	var page struct {
		Items []struct {
			Username string `json:"username"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.Items) != 1 || page.Items[0].Username != "alice.martin" {
		t.Errorf("search: %s", rec.Body)
	}
	rec = root.do(http.MethodGet, "/api/v1/users?q=%25", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.Items) != 0 {
		t.Errorf("%% matched: %s", rec.Body)
	}

	// An organization administrator sees neither other users nor their organizations.
	boss := a.login("boss")
	expect(t, boss.do(http.MethodGet, "/api/v1/users/"+alice.ID.String()+"/organizations", ""), http.StatusForbidden, "")
	expect(t, boss.do(http.MethodGet, "/api/v1/users?q=alice", ""), http.StatusForbidden, "")
	expect(t, root.do(http.MethodGet, "/api/v1/users/"+uuid.NewString()+"/organizations", ""), http.StatusNotFound, "")
}
