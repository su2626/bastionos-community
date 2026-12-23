// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api"
	"github.com/su2626/bastionos/services/controlplane/internal/apitoken"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// testAPI is the real API on a throwaway database.
type testAPI struct {
	t     *testing.T
	db    *store.DB
	mux   *http.ServeMux
	iam   *iam.Store
	authz *authz.Service
	auth  *auth.Service
	srv   *api.Server
}

func newTestAPI(t *testing.T) *testAPI {
	t.Helper()
	db := storetest.Migrated(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := auth.DefaultConfig()
	cfg.AttemptsPerMinute = 1000
	cfg.FailureDelay = 0 // the slowdown is auth's tests' business
	svc, err := auth.New(t.Context(), db, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	a := &testAPI{t: t, db: db, mux: http.NewServeMux(), iam: iam.New(db), authz: authz.New(db), auth: svc}
	srv := &api.Server{Auth: svc, APITokens: apitoken.New(db), SSHKeys: sshkey.New(db), Directory: a.iam, IAM: a.iam, Authz: a.authz, Idempotency: idempotency.New(db), Audit: audit.NewStore(db), Inventory: inventory.New(db), Access: access.New(db),
		CommandPolicies: commandpolicy.New(db), MaskingPolicies: maskpolicy.New(db)}
	a.srv = srv
	if err := api.Mount(a.mux, srv, log); err != nil {
		t.Fatal(err)
	}
	// Most tests work in organizations of their own beside the one made
	// at installation, as an Enterprise installation does; a.community()
	// goes back to the Community build (ADR-0113, ADR-0116).
	a.multiOrg()
	return a
}

// session is a logged-in browser.
type session struct {
	a      *testAPI
	cookie *http.Cookie
	csrf   string
}

// user creates a member of org with a password, optionally bound to role.
func (a *testAPI) user(org uuid.UUID, name string, role authz.Role) iam.User {
	a.t.Helper()
	u, err := a.iam.CreateMember(a.t.Context(), org, iam.UserCreate{Username: name, DisplayName: name})
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.auth.SetPassword(a.t.Context(), u, "password of "+name); err != nil {
		a.t.Fatal(err)
	}
	if role != "" {
		if _, err := a.authz.Bind(a.t.Context(), org, role, u.ID, uuid.Nil, uuid.Nil); err != nil {
			a.t.Fatal(err)
		}
	}
	return u
}

func (a *testAPI) login(name string) *session {
	a.t.Helper()
	rec := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"`+name+`","password":"password of `+name+`"}`, nil)
	if rec.Code != http.StatusOK {
		a.t.Fatalf("login %s: %d %s", name, rec.Code, rec.Body)
	}
	var info struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	return &session{a: a, cookie: rec.Result().Cookies()[0], csrf: info.CSRF}
}

func (a *testAPI) do(s *session, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if s != nil {
		req.AddCookie(s.cookie)
		req.Header.Set(auth.CSRFHeader, s.csrf)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	// As the public listener serves it: behind the relay guard.
	api.GuardRelay(a.mux).ServeHTTP(rec, req)
	return rec
}

func (s *session) do(method, path, body string) *httptest.ResponseRecorder {
	return s.a.do(s, method, path, body, nil)
}

func expect(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("got %d, want %d: %s", rec.Code, status, rec.Body)
	}
	if code != "" && !strings.Contains(rec.Body.String(), `"code":"`+code+`"`) {
		t.Fatalf("want code %s: %s", code, rec.Body)
	}
}

func TestOrganizationEndpoints(t *testing.T) {
	a := newTestAPI(t)
	a.multiOrg()
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	root := a.login("root")

	// Create, with idempotent retry.
	hdr := map[string]string{"Idempotency-Key": "create-acme-0001"}
	first := a.do(root, http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`, hdr)
	expect(t, first, http.StatusCreated, "")
	var acme struct {
		ID   uuid.UUID `json:"id"`
		Slug string
	}
	if err := json.Unmarshal(first.Body.Bytes(), &acme); err != nil || acme.Slug != "acme" {
		t.Fatalf("created %s", first.Body)
	}
	if loc := first.Header().Get("Location"); loc != "/api/v1/orgs/"+acme.ID.String() {
		t.Errorf("Location %q", loc)
	}
	replay := a.do(root, http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`, hdr)
	if replay.Code != http.StatusCreated || replay.Body.String() != first.Body.String() {
		t.Errorf("replay: %d %s", replay.Code, replay.Body)
	}
	expect(t, a.do(root, http.MethodPost, "/api/v1/orgs", `{"slug":"other","display_name":"Other"}`, hdr), http.StatusConflict, "IDEMPOTENCY_KEY_REUSED")
	expect(t, root.do(http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Again"}`), http.StatusConflict, "SLUG_TAKEN")
	if _, err := a.iam.CreateOrganization(t.Context(), "beta", "Beta"); err != nil {
		t.Fatal(err)
	}

	// Organization administrator of acme, plain member of acme, outsider.
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	a.user(store.SystemOrgID, "nobody", "")
	alice, bob, nobody, watcher := a.login("alice"), a.login("bob"), a.login("nobody"), a.login("watcher")
	acmePath := "/api/v1/orgs/" + acme.ID.String()

	// Listing: installation roles see all, members their own.
	count := func(s *session) int {
		rec := s.do(http.MethodGet, "/api/v1/orgs", "")
		expect(t, rec, http.StatusOK, "")
		var page struct{ Items []struct{ Slug string } }
		_ = json.Unmarshal(rec.Body.Bytes(), &page)
		return len(page.Items)
	}
	// The installation's organization (migration 0082), acme and beta.
	if n := count(root); n != 4 {
		t.Errorf("root sees %d organizations", n)
	}
	if n := count(watcher); n != 4 {
		t.Errorf("installation auditor sees %d organizations", n)
	}
	if n := count(bob); n != 1 {
		t.Errorf("member sees %d organizations", n)
	}
	page := root.do(http.MethodGet, "/api/v1/orgs?limit=2", "")
	if !strings.Contains(page.Body.String(), "next_cursor") {
		t.Errorf("no next page: %s", page.Body)
	}

	// Reading.
	expect(t, bob.do(http.MethodGet, acmePath, ""), http.StatusOK, "")
	expect(t, nobody.do(http.MethodGet, acmePath, ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, root.do(http.MethodGet, "/api/v1/orgs/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")

	// Creating needs the installation administrator.
	for _, s := range []*session{alice, bob, watcher} {
		expect(t, s.do(http.MethodPost, "/api/v1/orgs", `{"slug":"evil","display_name":"Evil"}`), http.StatusForbidden, "FORBIDDEN")
	}

	// Updating: the org admin renames, only the installation admin disables.
	expect(t, alice.do(http.MethodPatch, acmePath, `{"display_name":"Acme Corp"}`), http.StatusOK, "")
	expect(t, bob.do(http.MethodPatch, acmePath, `{"display_name":"Bob Corp"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodPatch, acmePath, `{"status":"disabled"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, nobody.do(http.MethodPatch, acmePath, `{"display_name":"x"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, root.do(http.MethodPatch, "/api/v1/orgs/"+store.SystemOrgID.String(), `{"status":"disabled"}`), http.StatusConflict, "SYSTEM_ORGANIZATION")
	expect(t, root.do(http.MethodPatch, acmePath, `{"status":"disabled"}`), http.StatusOK, "")
	// Members of a disabled organization lose access to it.
	expect(t, alice.do(http.MethodGet, acmePath, ""), http.StatusNotFound, "NOT_FOUND")
	if n := count(bob); n != 0 {
		t.Errorf("member of a disabled organization sees %d", n)
	}
}

func TestBreakGlassAdministersTheInstallation(t *testing.T) {
	a := newTestAPI(t)
	env := app.CommandEnv{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := setPassword(t.Context(), a.db, env, "system", "admin", "", "password of admin"); err != nil {
		t.Fatal(err)
	}
	// Running it again is harmless.
	if _, err := setPassword(t.Context(), a.db, env, "system", "admin", "", "password of admin"); err != nil {
		t.Fatal(err)
	}
	admin := a.login("admin")
	a.multiOrg()
	expect(t, admin.do(http.MethodPost, "/api/v1/orgs", `{"slug":"first","display_name":"First"}`), http.StatusCreated, "")
}

func TestRoleBindingEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	outsider := a.user(store.SystemOrgID, "outsider", "")
	g, err := a.iam.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "Auditors"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.iam.AddGroupMember(ctx, acme.ID, g.ID, bob.ID, iam.MembershipManual); err != nil {
		t.Fatal(err)
	}
	root, as, bs := a.login("root"), a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()

	perms := func(s *session, org uuid.UUID) string {
		rec := s.do(http.MethodGet, "/api/v1/orgs/"+org.String()+"/permissions", "")
		expect(t, rec, http.StatusOK, "")
		return rec.Body.String()
	}
	if p := perms(bs, acme.ID); strings.Contains(p, "members:read") {
		t.Errorf("bob before binding: %s", p)
	}
	expect(t, bs.do(http.MethodGet, base+"/role-bindings", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bs.do(http.MethodPost, base+"/role-bindings", `{"role":"org_admin","user_id":"`+bob.ID.String()+`"}`), http.StatusForbidden, "FORBIDDEN")

	// The org admin grants the auditor role to the group.
	rec := as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_auditor","group_id":"`+g.ID.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	if p := perms(bs, acme.ID); !strings.Contains(p, "members:read") || strings.Contains(p, "members:write") {
		t.Errorf("bob as auditor: %s", p)
	}
	expect(t, bs.do(http.MethodGet, base+"/role-bindings", ""), http.StatusOK, "")
	expect(t, as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_auditor","group_id":"`+g.ID.String()+`"}`), http.StatusConflict, "ALREADY_BOUND")
	// Subjects must belong to the organization; bodies name exactly one.
	expect(t, as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_admin","user_id":"`+outsider.ID.String()+`"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_admin"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_admin","user_id":"`+bob.ID.String()+`","group_id":"`+g.ID.String()+`"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, as.do(http.MethodPost, base+"/role-bindings", `{"role":"root","user_id":"`+bob.ID.String()+`"}`), http.StatusBadRequest, "VALIDATION_FAILED")

	// An organization administrator cannot touch the system organization.
	sys := "/api/v1/orgs/" + store.SystemOrgID.String()
	expect(t, as.do(http.MethodGet, sys+"/role-bindings", ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, as.do(http.MethodPost, sys+"/role-bindings", `{"role":"org_admin","user_id":"`+alice.ID.String()+`"}`), http.StatusNotFound, "NOT_FOUND")
	if p := perms(as, acme.ID); strings.Contains(p, "installation:") {
		t.Errorf("org admin holds installation permissions: %s", p)
	}
	if p := perms(root, acme.ID); !strings.Contains(p, "installation:organizations:write") {
		t.Errorf("installation admin: %s", p)
	}

	// The last installation administrator stays.
	rec = root.do(http.MethodGet, sys+"/role-bindings", "")
	expect(t, rec, http.StatusOK, "")
	var list struct{ Items []struct{ ID uuid.UUID } }
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) != 1 {
		t.Fatalf("system bindings %s", rec.Body)
	}
	expect(t, root.do(http.MethodDelete, sys+"/role-bindings/"+list.Items[0].ID.String(), ""), http.StatusConflict, "LAST_ADMIN")
	// An org admin can revoke in their organization; ids of another
	// organization are not found.
	var created struct{ ID uuid.UUID }
	rec = as.do(http.MethodPost, base+"/role-bindings", `{"role":"org_admin","user_id":"`+bob.ID.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	expect(t, root.do(http.MethodDelete, sys+"/role-bindings/"+created.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, as.do(http.MethodDelete, base+"/role-bindings/"+created.ID.String(), ""), http.StatusNoContent, "")
	expect(t, as.do(http.MethodDelete, base+"/role-bindings/"+created.ID.String(), ""), http.StatusNotFound, "NOT_FOUND")
}
