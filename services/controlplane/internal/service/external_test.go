// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestExternalMembers checks ADR-0043's rule on the real API: an external
// member holds no role, whether bound directly, through a custom role or
// through a group, and a member who holds one cannot be marked.
func TestExternalMembers(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "boss", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	ext := a.user(acme.ID, "ext", "")
	ops := a.user(acme.ID, "ops", authz.RoleOrgOperator)
	a.user(acme.ID, "plain", "")
	boss, base := a.login("boss"), "/api/v1/orgs/"+acme.ID.String()
	external := func(rec interface{ Bytes() []byte }) bool {
		t.Helper()
		var u struct {
			External *bool `json:"external"`
		}
		if err := json.Unmarshal(rec.Bytes(), &u); err != nil || u.External == nil {
			t.Fatalf("member without external: %s", rec.Bytes())
		}
		return *u.External
	}

	// Members are internal unless marked; only who changes members marks.
	rec := boss.do(http.MethodGet, base+"/members/"+ext.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	if external(rec.Body) {
		t.Fatal("a new member is external")
	}
	expect(t, a.login("plain").do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{"external":true}`), http.StatusForbidden, "")
	rec = boss.do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{"external":true}`)
	expect(t, rec, http.StatusOK, "")
	if !external(rec.Body) {
		t.Fatal("not marked")
	}
	expect(t, boss.do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{"external":true}`), http.StatusOK, "")
	expect(t, boss.do(http.MethodPut, base+"/members/"+uuid.NewString()+"/external", `{"external":true}`), http.StatusNotFound, "")
	expect(t, boss.do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{}`), http.StatusBadRequest, "")
	rec = boss.do(http.MethodGet, base+"/members?limit=100", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"username":"ext"`) || !strings.Contains(rec.Body.String(), `"external":true`) {
		t.Fatalf("list: %s", rec.Body)
	}

	// No role for an external member: built-in or custom.
	expect(t, boss.do(http.MethodPost, base+"/role-bindings", `{"role":"org_auditor","user_id":"`+ext.ID.String()+`"}`), http.StatusConflict, "MEMBER_EXTERNAL")
	desk := struct{ ID string }{a.customRole(t, acme.ID, "Desk", "assets:read")}
	expect(t, boss.do(http.MethodPost, base+"/role-bindings", `{"custom_role_id":"`+desk.ID+`","user_id":"`+ext.ID.String()+`"}`), http.StatusConflict, "MEMBER_EXTERNAL")

	// Nor through a group: the group's role is ignored for them.
	grp, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "admins"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.authz.Bind(ctx, acme.ID, authz.RoleOrgAdmin, uuid.Nil, grp.ID, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, grp.ID, ext.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	e := a.login("ext")
	for _, p := range []string{"/members", "/assets", "/groups", "/role-bindings"} {
		expect(t, e.do(http.MethodGet, base+p, ""), http.StatusForbidden, "")
	}
	// Internal again, the group's role applies.
	rec = boss.do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{"external":false}`)
	expect(t, rec, http.StatusOK, "")
	if external(rec.Body) {
		t.Fatal("still external")
	}
	expect(t, e.do(http.MethodGet, base+"/members", ""), http.StatusOK, "")

	// A member who holds a role cannot be marked; without it, they can.
	expect(t, boss.do(http.MethodPut, base+"/members/"+ops.ID.String()+"/external", `{"external":true}`), http.StatusConflict, "MEMBER_HOLDS_ROLE")
	rec = boss.do(http.MethodGet, base+"/role-bindings?limit=100", "")
	var bindings struct {
		Items []struct {
			ID     string  `json:"id"`
			UserID *string `json:"user_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bindings); err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings.Items {
		if b.UserID != nil && *b.UserID == ops.ID.String() {
			expect(t, boss.do(http.MethodDelete, base+"/role-bindings/"+b.ID, ""), http.StatusNoContent, "")
		}
	}
	expect(t, boss.do(http.MethodPut, base+"/members/"+ops.ID.String()+"/external", `{"external":true}`), http.StatusOK, "")

	// Members of the system organization administer the installation.
	rec = a.login("root").do(http.MethodGet, "/api/v1/users?limit=100", "")
	expect(t, rec, http.StatusOK, "")
	root, err := a.iam.GetUserByUsername(ctx, "root")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.login("root").do(http.MethodPut, "/api/v1/orgs/"+store.SystemOrgID.String()+"/members/"+root.ID.String()+"/external",
		`{"external":true}`), http.StatusBadRequest, "VALIDATION_FAILED")

	// Marking decides whether a group's roles reach a member: members:write
	// alone (a custom role) is not enough, roles:write is needed too.
	clerk := struct{ ID string }{a.customRole(t, acme.ID, "Clerk", "members:read", "members:write")}
	plain, err := a.iam.GetUserByUsername(ctx, "plain")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, boss.do(http.MethodPost, base+"/role-bindings", `{"custom_role_id":"`+clerk.ID+`","user_id":"`+plain.ID.String()+`"}`), http.StatusCreated, "")
	expect(t, a.login("plain").do(http.MethodPut, base+"/members/"+ext.ID.String()+"/external", `{"external":true}`), http.StatusForbidden, "")

	// Each marking is audited in the organization.
	rec = boss.do(http.MethodGet, base+"/audit-events?limit=200", "")
	expect(t, rec, http.StatusOK, "")
	if n := strings.Count(rec.Body.String(), `"external":`); n < 3 {
		t.Fatalf("audited markings: %d in %s", n, rec.Body)
	}
}
