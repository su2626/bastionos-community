// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// TestRolesByFunction checks, on the real API, that each role by function
// (ADR-0044) opens its own part of an organization and nothing else, and
// that none of them reaches the installation from the system organization.
func TestRolesByFunction(t *testing.T) {
	a := newTestAPI(t)
	a.srv.Connections = connect.New(a.db, nil)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{
		"op":  a.user(acme.ID, "op", authz.RoleOrgOperator).ID.String(),
		"acc": a.user(acme.ID, "acc", authz.RoleOrgAccessManager).ID.String(),
		"sup": a.user(acme.ID, "sup", authz.RoleOrgSupervisor).ID.String(),
	}
	base := "/api/v1/orgs/" + acme.ID.String()

	const (
		assets   = "/assets"
		accounts = "/accounts"
		policies = "/access-policies"
		groups   = "/groups"
		members  = "/members"
		sessions = "/connections"
		audit    = "/audit-events"
		roles    = "/role-bindings"
	)
	reads := []string{assets, accounts, policies, groups, members, sessions, audit, roles}
	for _, c := range []struct {
		user  string
		reads map[string]bool
		// One write the role holds, and one it does not.
		write, noWrite [2]string
	}{
		{"op", map[string]bool{assets: true, accounts: true},
			[2]string{assets, `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`},
			[2]string{groups, `{"name":"ops"}`}},
		{"acc", map[string]bool{assets: true, accounts: true, policies: true, groups: true, members: true},
			[2]string{groups, `{"name":"ops"}`},
			[2]string{assets, `{"name":"web-02","address":"10.0.0.2","platform":"linux","protocols":[{"name":"ssh","port":22}]}`}},
		{"sup", map[string]bool{assets: true, members: true, sessions: true},
			[2]string{},
			[2]string{groups, `{"name":"watchers"}`}},
	} {
		t.Run(c.user, func(t *testing.T) {
			s := a.login(c.user)
			for _, p := range reads {
				rec := s.do(http.MethodGet, base+p, "")
				allowed := rec.Code == http.StatusOK
				if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
					t.Errorf("GET %s: unexpected %d: %s", p, rec.Code, rec.Body)
				}
				if allowed != c.reads[p] {
					t.Errorf("GET %s: got %d, allowed should be %v", p, rec.Code, c.reads[p])
				}
			}
			if c.write[0] != "" {
				expect(t, s.do(http.MethodPost, base+c.write[0], c.write[1]), http.StatusCreated, "")
			}
			expect(t, s.do(http.MethodPost, base+c.noWrite[0], c.noWrite[1]), http.StatusForbidden, "")
			// No role by function gives a role, nor reaches the installation.
			expect(t, s.do(http.MethodPost, base+roles, `{"role":"org_admin","user_id":"`+ids[c.user]+`"}`), http.StatusForbidden, "")
			if rec := s.do(http.MethodGet, "/api/v1/users", ""); rec.Code != http.StatusForbidden {
				t.Errorf("GET /users: got %d", rec.Code)
			}
		})
	}

	// Managing groups is not a way to a role: a group that holds one keeps
	// its members and its status from whoever cannot give roles.
	t.Run("groups that hold a role", func(t *testing.T) {
		admins, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "admins"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.authz.Bind(ctx, acme.ID, authz.RoleOrgAdmin, uuid.Nil, admins.ID, uuid.Nil); err != nil {
			t.Fatal(err)
		}
		plain, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "plain"})
		if err != nil {
			t.Fatal(err)
		}
		s := a.login("acc")
		member := func(g uuid.UUID) string { return base + groups + "/" + g.String() + "/members/" + ids["acc"] }
		expect(t, s.do(http.MethodPut, member(plain.ID), ""), http.StatusNoContent, "")
		expect(t, s.do(http.MethodPut, member(admins.ID), ""), http.StatusForbidden, "")
		if rec := s.do(http.MethodGet, base+roles, ""); rec.Code != http.StatusForbidden {
			t.Errorf("after the refused join, GET role-bindings: got %d", rec.Code)
		}
		if err := a.iam.AddGroupMember(ctx, acme.ID, admins.ID, uuid.MustParse(ids["op"]), iam.MembershipManual); err != nil {
			t.Fatal(err)
		}
		expect(t, s.do(http.MethodDelete, base+groups+"/"+admins.ID.String()+"/members/"+ids["op"], ""), http.StatusForbidden, "")
		expect(t, s.do(http.MethodPatch, base+groups+"/"+admins.ID.String(), `{"status":"disabled"}`), http.StatusForbidden, "")
		expect(t, s.do(http.MethodPatch, base+groups+"/"+admins.ID.String(), `{"description":"the administrators"}`), http.StatusOK, "")
		// An administrator still manages it.
		a.user(acme.ID, "root", authz.RoleOrgAdmin)
		expect(t, a.login("root").do(http.MethodPut, member(admins.ID), ""), http.StatusNoContent, "")
	})

	t.Run("in the system organization", func(t *testing.T) {
		for _, r := range []authz.Role{authz.RoleOrgOperator, authz.RoleOrgAccessManager, authz.RoleOrgSupervisor} {
			for _, p := range authz.RolePermissions(r, true) {
				if len(p) > 13 && p[:13] == "installation:" {
					t.Errorf("%s holds %s in the system organization", r, p)
				}
			}
		}
	})
}
