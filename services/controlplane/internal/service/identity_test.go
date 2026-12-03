// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

func decodeID(t *testing.T, body string) uuid.UUID {
	t.Helper()
	var v struct{ ID uuid.UUID }
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.ID == uuid.Nil {
		t.Fatalf("no id in %s", body)
	}
	return v.ID
}

func TestMemberEndpoints(t *testing.T) {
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
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	carol := a.user(beta.ID, "carol", "")
	root, alice, bob := a.login("root"), a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String() + "/members"

	// The org admin creates a member; a retry replays.
	hdr := map[string]string{"Idempotency-Key": "create-dave-0001"}
	first := a.do(alice, http.MethodPost, base, `{"username":"dave","display_name":"Dave"}`, hdr)
	expect(t, first, http.StatusCreated, "")
	dave := decodeID(t, first.Body.String())
	if loc := first.Header().Get("Location"); loc != base+"/"+dave.String() {
		t.Errorf("Location %q", loc)
	}
	replay := a.do(alice, http.MethodPost, base, `{"username":"dave","display_name":"Dave"}`, hdr)
	if replay.Code != http.StatusCreated || replay.Body.String() != first.Body.String() {
		t.Errorf("replay: %d %s", replay.Code, replay.Body)
	}
	expect(t, alice.do(http.MethodPost, base, `{"username":"dave","display_name":"Again"}`), http.StatusConflict, "USERNAME_TAKEN")
	expect(t, alice.do(http.MethodPost, base, `{"username":"Bad Name!","display_name":"x"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, bob.do(http.MethodPost, base, `{"username":"eve","display_name":"Eve"}`), http.StatusForbidden, "FORBIDDEN")
	// Same key, same user, other organization: refused, never a replay of
	// the other organization's answer.
	betaMembers := "/api/v1/orgs/" + beta.ID.String() + "/members"
	expect(t, a.do(root, http.MethodPost, betaMembers, `{"username":"frank","display_name":"Frank"}`, map[string]string{"Idempotency-Key": "shared-key-0001"}), http.StatusCreated, "")
	expect(t, a.do(root, http.MethodPost, base, `{"username":"frank","display_name":"Frank"}`, map[string]string{"Idempotency-Key": "shared-key-0001"}), http.StatusConflict, "IDEMPOTENCY_KEY_REUSED")

	// An organization that does not exist is not found, even for the
	// installation administrator.
	expect(t, root.do(http.MethodPost, "/api/v1/orgs/"+uuid.NewString()+"/members", `{"username":"ghost","display_name":"Ghost"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, root.do(http.MethodPost, "/api/v1/orgs/"+uuid.NewString()+"/groups", `{"name":"Ghosts"}`), http.StatusNotFound, "NOT_FOUND")
	for _, path := range []string{"/members", "/groups", "/role-bindings", "/permissions", "/audit-events", ""} {
		for _, org := range []string{uuid.NewString(), uuid.Nil.String()} {
			expect(t, root.do(http.MethodGet, "/api/v1/orgs/"+org+path, ""), http.StatusNotFound, "NOT_FOUND")
		}
	}

	// Listing and reading: members need members:read, outsiders see nothing.
	rec := alice.do(http.MethodGet, base+"?limit=2", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), "next_cursor") {
		t.Errorf("no next page: %s", rec.Body)
	}
	expect(t, bob.do(http.MethodGet, base, ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodGet, base+"/"+dave.String(), ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, base+"/"+carol.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodGet, base+"?cursor=garbage", ""), http.StatusBadRequest, "VALIDATION_FAILED")

	// Adding an existing user reaches other organizations: installation only.
	expect(t, alice.do(http.MethodPut, base+"/"+carol.ID.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, root.do(http.MethodPut, base+"/"+carol.ID.String(), ""), http.StatusNoContent, "")
	expect(t, root.do(http.MethodPut, base+"/"+carol.ID.String(), ""), http.StatusNoContent, "")
	expect(t, root.do(http.MethodPut, base+"/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodGet, base+"/"+carol.ID.String(), ""), http.StatusOK, "")

	// Removing.
	expect(t, alice.do(http.MethodDelete, base+"/"+carol.ID.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, base+"/"+carol.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bob.do(http.MethodDelete, base+"/"+dave.String(), ""), http.StatusForbidden, "FORBIDDEN")

	// The last installation administrator cannot leave the system
	// organization.
	rootUser, err := a.iam.GetUserByUsername(ctx, "root")
	if err != nil {
		t.Fatal(err)
	}
	sys := "/api/v1/orgs/" + store.SystemOrgID.String() + "/members/"
	expect(t, root.do(http.MethodDelete, sys+rootUser.ID.String(), ""), http.StatusConflict, "LAST_ADMIN")
}

func TestGroupEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(beta.ID, "carol", "")
	a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, bs, bea := a.login("alice"), a.login("bob"), a.login("bea")
	base := "/api/v1/orgs/" + acme.ID.String() + "/groups"

	rec := alice.do(http.MethodPost, base, `{"name":"Ops","description":"Operators"}`)
	expect(t, rec, http.StatusCreated, "")
	ops := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base, `{"name":"Ops"}`), http.StatusConflict, "GROUP_NAME_TAKEN")
	expect(t, alice.do(http.MethodPost, base, `{"name":""}`), http.StatusBadRequest, "")
	expect(t, bs.do(http.MethodPost, base, `{"name":"Mine"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodPost, base, `{"name":"Evil"}`), http.StatusNotFound, "NOT_FOUND")

	g := base + "/" + ops.String()
	expect(t, alice.do(http.MethodGet, base, ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, g, ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, base+"/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodPatch, g, `{"name":"Operations"}`), http.StatusOK, "")
	// Searched on the server, ignoring case: a picker never loads them all.
	expect(t, alice.do(http.MethodPost, base, `{"name":"DBA"}`), http.StatusCreated, "")
	for q, want := range map[string]string{"perat": "Operations", "dba": "DBA", "zz": ""} {
		rec := alice.do(http.MethodGet, base+"?q="+url.QueryEscape(q), "")
		expect(t, rec, http.StatusOK, "")
		var page struct{ Items []struct{ Name string } }
		_ = json.Unmarshal(rec.Body.Bytes(), &page)
		if (want == "" && len(page.Items) != 0) || (want != "" && (len(page.Items) != 1 || page.Items[0].Name != want)) {
			t.Errorf("q=%s: %s", q, rec.Body)
		}
	}
	expect(t, bs.do(http.MethodPatch, g, `{"name":"Mine"}`), http.StatusForbidden, "FORBIDDEN")

	// Members: only users of the organization.
	expect(t, alice.do(http.MethodPut, g+"/members/"+bob.ID.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodPut, g+"/members/"+bob.ID.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodPut, g+"/members/"+carol.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
	rec = alice.do(http.MethodGet, g+"/members", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), bob.ID.String()) || !strings.Contains(rec.Body.String(), `"source":"manual"`) {
		t.Errorf("members %s", rec.Body)
	}
	// Another organization's admin cannot reach the group through theirs.
	other := "/api/v1/orgs/" + beta.ID.String() + "/groups/" + ops.String()
	expect(t, bea.do(http.MethodGet, other, ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bea.do(http.MethodPut, other+"/members/"+carol.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")

	expect(t, alice.do(http.MethodDelete, g+"/members/"+bob.ID.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, g+"/members/"+bob.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
}

func TestUserEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	rs, watcher, alice := a.login("root"), a.login("watcher"), a.login("alice")
	bs := a.login("bob")

	rec := watcher.do(http.MethodGet, "/api/v1/users", "")
	expect(t, rec, http.StatusOK, "")
	var page struct{ Items []struct{ Username string } }
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 4 {
		t.Errorf("users %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, "/api/v1/users", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, watcher.do(http.MethodGet, "/api/v1/users/"+bob.ID.String(), ""), http.StatusOK, "")
	expect(t, watcher.do(http.MethodGet, "/api/v1/users/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodGet, "/api/v1/users/"+bob.ID.String(), ""), http.StatusForbidden, "FORBIDDEN")

	bobPath := "/api/v1/users/" + bob.ID.String()
	expect(t, watcher.do(http.MethodPatch, bobPath, `{"display_name":"Robert"}`), http.StatusForbidden, "FORBIDDEN")
	rec = rs.do(http.MethodPatch, bobPath, `{"display_name":"Robert","email":"bob@example.test"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"display_name":"Robert"`) {
		t.Errorf("updated %s", rec.Body)
	}
	expect(t, rs.do(http.MethodPatch, bobPath, `{"email":"not an address"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, rs.do(http.MethodPatch, bobPath, `{}`), http.StatusBadRequest, "VALIDATION_FAILED")

	// Disabling ends the user's sessions.
	expect(t, rs.do(http.MethodPatch, bobPath, `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, bs.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusUnauthorized, "")
	expect(t, rs.do(http.MethodPatch, bobPath, `{"status":"active"}`), http.StatusOK, "")

	// Nobody disables themselves, and the last administrator stays: a
	// refused status change leaves the profile untouched as well.
	rootPath := "/api/v1/users/" + root.ID.String()
	expect(t, rs.do(http.MethodPatch, rootPath, `{"status":"disabled"}`), http.StatusConflict, "SELF_DISABLE")
	// An administrator through a group does not count: users bound
	// directly must remain.
	grouped := a.user(store.SystemOrgID, "grouped", "")
	admins, err := a.iam.CreateGroup(ctx, store.SystemOrgID, iam.GroupCreate{Name: "Admins"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, store.SystemOrgID, admins.ID, grouped.ID, iam.MembershipManual); err != nil {
		t.Fatal(err)
	}
	if _, err := a.authz.Bind(ctx, store.SystemOrgID, authz.RoleOrgAdmin, uuid.Nil, admins.ID, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	gs := a.login("grouped")
	expect(t, gs.do(http.MethodPatch, rootPath, `{"display_name":"Renamed","status":"disabled"}`), http.StatusConflict, "LAST_ADMIN")
	got, err := a.iam.GetUser(ctx, root.ID)
	if err != nil || got.DisplayName != "root" || got.Status != "active" {
		t.Errorf("after refused update: %+v %v", got, err)
	}
	expect(t, gs.do(http.MethodDelete, "/api/v1/orgs/"+store.SystemOrgID.String()+"/members/"+root.ID.String(), ""), http.StatusConflict, "LAST_ADMIN")
	// With a second direct administrator, the change goes through.
	a.user(store.SystemOrgID, "second", authz.RoleOrgAdmin)
	expect(t, gs.do(http.MethodPatch, rootPath, `{"status":"disabled"}`), http.StatusOK, "")
}

func TestMemberPassword(t *testing.T) {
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
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	shared := a.user(acme.ID, "shared", "")
	if err := a.iam.AddMember(ctx, beta.ID, shared.ID); err != nil {
		t.Fatal(err)
	}
	outsider := a.user(beta.ID, "carol", "")
	root, alice, bobS := a.login("root"), a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String() + "/members/"

	// The organization administrator sets bob's password: bob's sessions
	// end, the new password logs in.
	expect(t, alice.do(http.MethodPut, base+bob.ID.String()+"/password", `{"password":"a brand new secret"}`), http.StatusNoContent, "")
	expect(t, bobS.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	login := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"bob","password":"a brand new secret"}`, nil)
	expect(t, login, http.StatusOK, "")

	// The policy applies; the password is required.
	expect(t, alice.do(http.MethodPut, base+bob.ID.String()+"/password", `{"password":"short"}`), http.StatusBadRequest, "PASSWORD_REJECTED")
	expect(t, alice.do(http.MethodPut, base+bob.ID.String()+"/password", `{"password":"bob"}`), http.StatusBadRequest, "PASSWORD_REJECTED")
	expect(t, alice.do(http.MethodPut, base+bob.ID.String()+"/password", `{}`), http.StatusBadRequest, "")

	// A user shared with another organization is the installation
	// administrator's to change; a non-member is not found; a plain
	// member may not.
	expect(t, alice.do(http.MethodPut, base+shared.ID.String()+"/password", `{"password":"a brand new secret"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, root.do(http.MethodPut, base+shared.ID.String()+"/password", `{"password":"a brand new secret"}`), http.StatusNoContent, "")
	// Even while the other organization is disabled: the membership comes
	// back with it.
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateOrganization(ctx, beta.ID, iam.OrganizationUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPut, base+shared.ID.String()+"/password", `{"password":"a brand new secret"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodPut, base+outsider.ID.String()+"/password", `{"password":"a brand new secret"}`), http.StatusNotFound, "NOT_FOUND")
	a.user(acme.ID, "dave", "")
	expect(t, a.login("dave").do(http.MethodPut, base+bob.ID.String()+"/password", `{"password":"another brand new one"}`), http.StatusForbidden, "FORBIDDEN")
}
