// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// testLicense imports the license vector name, signed by the vectors' root.
func testLicense(t *testing.T, a *testAPI, name string, by uuid.UUID) *licensing.Store {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "libs", "go", "license", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RootPublicKey string          `json:"root_public_key"`
		Registry      json.RawMessage `json:"registry"`
		Cases         []struct {
			Name    string          `json:"name"`
			License json.RawMessage `json:"license"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	root, err := license.ParsePublicKey(v.RootPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	st := licensing.New(a.db)
	st.Root = root
	for _, c := range v.Cases {
		if c.Name == name {
			if _, err := st.Import(t.Context(), by, c.License, v.Registry); err != nil {
				t.Fatal(err)
			}
			return st
		}
	}
	t.Fatalf("no license vector %s", name)
	return nil
}

// fakeModule is a premium module: it records what it is sent and answers
// what it is told.
type fakeModule struct {
	mu      sync.Mutex
	got     []*http.Request
	bodies  []string
	status  int
	ctype   string
	answer  string
	modules *modules.Registry
	url     *url.URL
	client  *http.Client
}

// also makes the fake answer for the modules ids too.
func (f *fakeModule) also(ids ...string) {
	urls := map[string]*url.URL{modules.AccessWorkflow: f.url, modules.SecretsAutopilot: f.url, modules.InfrastructureDiscovery: f.url,
		modules.ComplianceCenter: f.url, modules.OperationsHA: f.url}
	for _, id := range ids {
		urls[id] = f.url
	}
	f.modules = modules.New(urls, func(string) *http.Client { return f.client })
}

func newFakeModule(t *testing.T) *fakeModule {
	f := &fakeModule{status: http.StatusOK, ctype: "application/json", answer: `{"items":[]}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.got, f.bodies = append(f.got, r), append(f.bodies, string(b))
		status, ctype, answer := f.status, f.ctype, f.answer
		f.mu.Unlock()
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	f.url, f.client = u, srv.Client()
	f.modules = modules.New(map[string]*url.URL{modules.AccessWorkflow: u, modules.SecretsAutopilot: u, modules.InfrastructureDiscovery: u,
		modules.ComplianceCenter: u, modules.OperationsHA: u},
		func(string) *http.Client { return srv.Client() })
	return f
}

func (f *fakeModule) last() (*http.Request, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.got) == 0 {
		return nil, ""
	}
	return f.got[len(f.got)-1], f.bodies[len(f.bodies)-1]
}

func (f *fakeModule) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

func (f *fakeModule) set(status int, ctype, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.ctype, f.answer = status, ctype, answer
}

// TestModuleOperations (ADR-0075): the console's module operations are
// checked by the core (member, permission, license) and forwarded with the
// caller; a module that misbehaves is unavailable, never trusted.
func TestModuleOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.iam.CreateOrganization(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	a.user(other.ID, "carol", "")
	aliceC, bobC, carolC := a.login("alice"), a.login("bob"), a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()

	// Nothing configured, no license: listed, neither entitled nor reached.
	rec := bobC.do(http.MethodGet, base+"/modules", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `{"configured":false,"entitled":false,"id":"access-workflow"}`) {
		t.Fatalf("modules: %s", rec.Body)
	}
	expect(t, carolC.do(http.MethodGet, base+"/modules", ""), http.StatusNotFound, "NOT_FOUND")
	request := `{"account_id":"` + uuid.NewString() + `","actions":["connect"],"reason":"incident 42","duration_minutes":60}`
	expect(t, bobC.do(http.MethodPost, base+"/access-requests", request), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, bobC.do(http.MethodGet, base+"/access-requests", ""), http.StatusServiceUnavailable, "MODULE_UNAVAILABLE")

	fake := newFakeModule(t)
	a.srv.Modules = fake.modules
	expect(t, bobC.do(http.MethodPost, base+"/access-requests", request), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)
	rec = bobC.do(http.MethodGet, base+"/modules", "")
	if !strings.Contains(rec.Body.String(), `{"configured":true,"entitled":true,"id":"access-workflow"}`) ||
		!strings.Contains(rec.Body.String(), `{"configured":false,"entitled":false,"id":"security-intelligence"}`) {
		t.Fatalf("modules: %s", rec.Body)
	}

	// Forwarded with the caller; the answer passes through.
	created := `{"id":"` + uuid.NewString() + `","status":"pending"}`
	fake.set(http.StatusCreated, "application/json", created)
	rec = bobC.do(http.MethodPost, base+"/access-requests", request)
	expect(t, rec, http.StatusCreated, "")
	if strings.TrimSpace(rec.Body.String()) != created {
		t.Fatalf("answer: %s", rec.Body)
	}
	r, body := fake.last()
	bob, _ := a.iam.GetUserByUsername(ctx, "bob")
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/access-requests" || r.Method != http.MethodPost ||
		r.Header.Get(modules.HeaderOrg) != acme.ID.String() || r.Header.Get(modules.HeaderUser) != bob.ID.String() ||
		r.Header.Get(modules.HeaderUserName) != "bob" || r.Header.Get(modules.HeaderPermissions) != "" ||
		!strings.Contains(body, `"reason":"incident 42"`) {
		t.Fatalf("forwarded: %s %s %v %s", r.Method, r.URL, r.Header, body)
	}
	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, aliceC.do(http.MethodGet, base+"/access-requests?view=all&status=pending&limit=10", ""), http.StatusOK, "")
	r, _ = fake.last()
	if r.URL.Query().Get("view") != "all" || r.URL.Query().Get("status") != "pending" || r.URL.Query().Get("limit") != "10" ||
		r.Header.Get(modules.HeaderPermissions) != "access_requests:read,access_requests:configure" || r.Header.Get(modules.HeaderUser) != alice.ID.String() {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}

	// The contract is checked before anything is sent.
	n := fake.calls()
	expect(t, bobC.do(http.MethodPost, base+"/access-requests", `{"account_id":"x"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, bobC.do(http.MethodGet, base+"/access-requests?view=everything", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	// Workflows: configure to change, read or configure to see.
	workflow := `{"name":"prod","targets":{"all":true},"requesters":{"all":true},"max_duration_minutes":240,"stages":[{"name":"leads","approvers":{"users":["` + alice.ID.String() + `"]},"required":1}]}`
	expect(t, bobC.do(http.MethodPost, base+"/approval-workflows", workflow), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodGet, base+"/approval-workflows", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, carolC.do(http.MethodGet, base+"/access-requests", ""), http.StatusNotFound, "NOT_FOUND")
	if fake.calls() != n {
		t.Fatal("a refused operation reached the module")
	}
	fake.set(http.StatusCreated, "application/json", `{"id":"`+uuid.NewString()+`"}`)
	expect(t, aliceC.do(http.MethodPost, base+"/approval-workflows", workflow), http.StatusCreated, "")
	// The designer's operations (premium ADR-0012): drafts and publication
	// need configure, a simulation reading.
	wfPath := base + "/approval-workflows/" + uuid.NewString()
	n = fake.calls()
	expect(t, bobC.do(http.MethodPut, wfPath+"/draft", workflow), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodPost, wfPath+"/publish", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodPost, wfPath+"/simulate", `{"requester_id":"`+uuid.NewString()+`","account_id":"`+uuid.NewString()+`"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodPost, wfPath+"/simulate", `{"requester_id":"x"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != n {
		t.Fatal("a refused operation reached the module")
	}
	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, aliceC.do(http.MethodGet, wfPath+"/versions", ""), http.StatusOK, "")
	expect(t, aliceC.do(http.MethodPost, wfPath+"/publish", ""), http.StatusOK, "")

	// A module answering outside its contract is unavailable.
	for _, c := range []struct {
		status        int
		ctype, answer string
	}{
		{http.StatusInternalServerError, "application/json", `{"code":"boom"}`},
		{http.StatusOK, "text/html", `<html>`},
		{http.StatusOK, "application/json", `{"items":`},
		{http.StatusAccepted, "application/json", `{}`},
	} {
		fake.set(c.status, c.ctype, c.answer)
		expect(t, bobC.do(http.MethodGet, base+"/access-requests", ""), http.StatusServiceUnavailable, "MODULE_UNAVAILABLE")
	}
	// The module's refusals pass through.
	fake.set(http.StatusConflict, "application/problem+json", `{"code":"REQUEST_DECIDED","status":409,"title":"Already decided","type":"x"}`)
	expect(t, bobC.do(http.MethodPost, base+"/access-requests/"+uuid.NewString()+"/approve", `{"comment":"ok"}`), http.StatusConflict, "REQUEST_DECIDED")

	// After the license: reading, cancelling and revoking only.
	a.srv.License = licensing.New(a.db)
	fake.set(http.StatusOK, "application/json", `{"id":"x"}`)
	id := uuid.NewString()
	expect(t, bobC.do(http.MethodPost, base+"/access-requests/"+id+"/cancel", ""), http.StatusOK, "")
	expect(t, bobC.do(http.MethodPost, base+"/access-requests/"+id+"/revoke", `{"comment":"done"}`), http.StatusOK, "")
	expect(t, bobC.do(http.MethodGet, base+"/access-requests/"+id, ""), http.StatusOK, "")
	expect(t, bobC.do(http.MethodPost, base+"/access-requests/"+id+"/approve", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, bobC.do(http.MethodPost, base+"/access-requests", request), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	r, _ = fake.last()
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/access-requests/"+id {
		t.Fatalf("last forwarded: %s", r.URL)
	}
}

// TestRotationScheduleOperations (ADR-0077): Secrets Autopilot's
// operations, forwarded like Access Workflow's: secrets:write to change a
// schedule, accounts:read or secrets:write to see one; after the license,
// reading and deleting only.
func TestRotationScheduleOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	aliceC, bobC := a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()
	fake := newFakeModule(t)
	a.srv.Modules = fake.modules
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)

	schedule := `{"name":"Web","targets":{"nodes":["` + uuid.NewString() + `"]},"interval_days":30,"window":{"start_hour":1,"hours":4}}`
	expect(t, bobC.do(http.MethodPost, base+"/rotation-schedules", schedule), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodGet, base+"/rotation-schedules", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodGet, base+"/rotation-runs", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodPost, base+"/rotation-schedules", `{"name":"x","targets":{},"password_length":8}`),
		http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodGet, base+"/rotation-runs?status=lost", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusCreated, "application/json", `{"id":"`+uuid.NewString()+`"}`)
	expect(t, aliceC.do(http.MethodPost, base+"/rotation-schedules", schedule), http.StatusCreated, "")
	r, body := fake.last()
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/rotation-schedules" || r.Header.Get(modules.HeaderUser) != alice.ID.String() ||
		r.Header.Get(modules.HeaderPermissions) != "accounts:read,secrets:write" || !strings.Contains(body, `"interval_days":30`) {
		t.Fatalf("forwarded: %s %v %s", r.URL, r.Header, body)
	}
	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	sched := uuid.NewString()
	expect(t, aliceC.do(http.MethodGet, base+"/rotation-runs?schedule_id="+sched+"&status=refused&limit=5", ""), http.StatusOK, "")
	r, _ = fake.last()
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/rotation-runs" || r.URL.Query().Get("schedule_id") != sched ||
		r.URL.Query().Get("status") != "refused" || r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s", r.URL)
	}
	expect(t, aliceC.do(http.MethodGet, base+"/rotation-schedules/"+sched+"/accounts", ""), http.StatusOK, "")
	fake.set(http.StatusConflict, "application/problem+json", `{"code":"SCHEDULE_DISABLED","status":409,"title":"Schedule disabled","type":"x"}`)
	expect(t, aliceC.do(http.MethodPost, base+"/rotation-schedules/"+sched+"/run", ""), http.StatusConflict, "SCHEDULE_DISABLED")
	r, _ = fake.last()
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/rotation-schedules/"+sched+"/run" || r.Method != http.MethodPost {
		t.Fatalf("forwarded: %s %s", r.Method, r.URL)
	}

	// After the license: reading and deleting only.
	a.srv.License = licensing.New(a.db)
	fake.set(http.StatusOK, "application/json", `{"id":"x"}`)
	expect(t, aliceC.do(http.MethodGet, base+"/rotation-schedules/"+sched, ""), http.StatusOK, "")
	expect(t, aliceC.do(http.MethodPut, base+"/rotation-schedules/"+sched, schedule), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/rotation-schedules/"+sched+"/run", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	fake.set(http.StatusNoContent, "application/json", ``)
	expect(t, aliceC.do(http.MethodDelete, base+"/rotation-schedules/"+sched, ""), http.StatusNoContent, "")
}

// moduleClient calls the module API as peer.
type moduleClient struct {
	t    *testing.T
	mux  *http.ServeMux
	peer string
	org  uuid.UUID
}

func (m *moduleClient) do(method, path, body string) *httptest.ResponseRecorder {
	m.t.Helper()
	req := httptest.NewRequest(method, moduleapi.Prefix+"/orgs/"+m.org.String()+path, bytes.NewBufferString(body))
	req.Header.Set("X-Test-Peer", m.peer)
	rec := httptest.NewRecorder()
	m.mux.ServeHTTP(rec, req)
	return rec
}

// TestModuleAPI (ADR-0075): what a module may ask of the core. Grants are
// access policies the module manages, bounded and never edited; only
// Access Workflow uses these routes.
func TestModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	aliceC := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceC.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/nodes", `{"name":"db","parent_id":"`+prod.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	dbNode := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/assets", `{"name":"pg-01","address":"10.0.0.5","platform":"linux","node_id":"`+dbNode.String()+`","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.6","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"postgres","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	pgAccount := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/assets/"+web.String()+"/accounts", `{"username":"deploy","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	webAccount := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/groups", `{"name":"dba"}`)
	expect(t, rec, http.StatusCreated, "")
	dba := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPut, base+"/groups/"+dba.String()+"/members/"+bob.ID.String(), "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated && rec.Code != http.StatusNoContent {
		t.Fatalf("group member: %d %s", rec.Code, rec.Body)
	}

	acc := access.New(a.db)
	now := time.Now()
	lic := testLicense(t, a, "pro-active", bob.ID)
	mux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: acc, License: entitlements{lic}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mux)
	aw := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/access-workflow", org: acme.ID}
	sa := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}
	gw := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/gateway/ssh", org: acme.ID}

	// Grants are Access Workflow's, by its certificate; a gateway reads
	// nothing here.
	for _, c := range []*moduleClient{sa, gw} {
		expect(t, c.do(http.MethodGet, "/grants", ""), http.StatusForbidden, "FORBIDDEN")
	}
	expect(t, gw.do(http.MethodGet, "/users/"+bob.ID.String(), ""), http.StatusForbidden, "FORBIDDEN")

	// Members, with their active groups; accounts, with every node above.
	rec = aw.do(http.MethodGet, "/users/"+bob.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"active":true,"groups":["`+dba.String()+`"]`) {
		t.Fatalf("user: %s", rec.Body)
	}
	expect(t, aw.do(http.MethodGet, "/users/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")
	rec = aw.do(http.MethodGet, "/accounts/"+pgAccount.String(), "")
	expect(t, rec, http.StatusOK, "")
	var account moduleapi.Account
	if err := json.Unmarshal(rec.Body.Bytes(), &account); err != nil || account.AssetName != "pg-01" || len(account.Nodes) != 2 ||
		!account.Active || len(account.Protocols) != 1 {
		t.Fatalf("account: %s", rec.Body)
	}

	// The catalog: active accounts in the scopes, searched.
	catalog := func(body string) []string {
		t.Helper()
		rec := aw.do(http.MethodPost, "/catalog", body)
		expect(t, rec, http.StatusOK, "")
		var p moduleapi.CatalogPage
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, i := range p.Items {
			out = append(out, i.AssetName+"/"+i.Username)
		}
		return out
	}
	if got := catalog(`{"scopes":[{"nodes":["` + prod.String() + `"]}]}`); len(got) != 1 || got[0] != "pg-01/postgres" {
		t.Fatalf("catalog of prod: %v", got)
	}
	if got := catalog(`{"scopes":[{"all":true}],"q":"DEP"}`); len(got) != 1 || got[0] != "web-01/deploy" {
		t.Fatalf("catalog search: %v", got)
	}
	if got := catalog(`{"scopes":[{"accounts":["` + webAccount.String() + `"]},{"assets":["` + pg.String() + `"]}]}`); len(got) != 2 {
		t.Fatalf("catalog of two scopes: %v", got)
	}
	if got := catalog(`{"scopes":[]}`); len(got) != 0 {
		t.Fatalf("empty scope: %v", got)
	}
	expect(t, aw.do(http.MethodPost, "/catalog", `{"scopes":[],"q":"a\u0000"}`), http.StatusBadRequest, "BAD_REQUEST")

	// A grant opens the account to the user until its end.
	allowed := func() bool {
		t.Helper()
		d, err := acc.Decide(ctx, acme.ID, access.Request{User: bob.ID, Account: pgAccount, Protocol: "ssh", At: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return d.Allowed
	}
	if allowed() {
		t.Fatal("allowed before any grant")
	}
	grant := func(until time.Duration, extra string) *httptest.ResponseRecorder {
		return aw.do(http.MethodPost, "/grants", `{"user_id":"`+bob.ID.String()+`","account_id":"`+pgAccount.String()+`","actions":["connect"],"valid_until":"`+
			now.Add(until).UTC().Format(time.RFC3339)+`","reference":"req-1"`+extra+`}`)
	}
	expect(t, grant(32*24*time.Hour, ""), http.StatusBadRequest, "INVALID_GRANT")
	expect(t, grant(-time.Hour, ""), http.StatusBadRequest, "INVALID_GRANT")
	expect(t, grant(time.Hour, `,"valid_from":"`+now.Add(40*24*time.Hour).UTC().Format(time.RFC3339)+`"`), http.StatusBadRequest, "INVALID_GRANT")
	expect(t, aw.do(http.MethodPost, "/grants", `{"user_id":"`+bob.ID.String()+`","account_id":"`+pgAccount.String()+`","actions":["root"],"valid_until":"`+
		now.Add(time.Hour).UTC().Format(time.RFC3339)+`","reference":"req-1"}`), http.StatusBadRequest, "INVALID_GRANT")
	rec = grant(time.Hour, "")
	expect(t, rec, http.StatusCreated, "")
	var g moduleapi.Grant
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil || g.User != bob.ID || g.Account != pgAccount || g.Reference != "req-1" {
		t.Fatalf("grant: %s", rec.Body)
	}
	if !allowed() {
		t.Fatal("not allowed with a grant")
	}
	expect(t, grant(time.Hour, ""), http.StatusConflict, "GRANT_EXISTS")

	// An administrator sees it, cannot change it, may delete it.
	rec = aliceC.do(http.MethodGet, base+"/access-policies/"+g.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"managed_by":"access-workflow"`) || !strings.Contains(rec.Body.String(), `"reference":"req-1"`) {
		t.Fatalf("policy: %s", rec.Body)
	}
	expect(t, aliceC.do(http.MethodPut, base+"/access-policies/"+g.ID.String(),
		`{"name":"forever","effect":"allow","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+pgAccount.String()+`"]}}`),
		http.StatusConflict, "POLICY_MANAGED")
	rec = aw.do(http.MethodGet, "/grants", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), g.ID.String()) {
		t.Fatalf("grants: %s", rec.Body)
	}

	// Revoking works whatever the license; creating needs it.
	expect(t, aw.do(http.MethodDelete, "/grants/"+uuid.NewString(), ""), http.StatusNotFound, "NOT_FOUND")
	rec = aliceC.do(http.MethodPost, base+"/access-policies", `{"name":"admin's","effect":"allow","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+webAccount.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	expect(t, aw.do(http.MethodDelete, "/grants/"+decodeID(t, rec.Body.String()).String(), ""), http.StatusNotFound, "NOT_FOUND")
	if _, err := lic.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	expect(t, grant(2*time.Hour, ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aw.do(http.MethodDelete, "/grants/"+g.ID.String(), ""), http.StatusNoContent, "")
	if allowed() {
		t.Fatal("allowed after revocation")
	}

	// Audit events go to the organization's chain, named for the module.
	expect(t, aw.do(http.MethodPost, "/audit", `{"event":"request.approved","actor":{"id":"`+bob.ID.String()+`","name":"bob"},"target":{"request_id":"req-1"},"outcome":"success","data":{"stage":1}}`),
		http.StatusNoContent, "")
	expect(t, aw.do(http.MethodPost, "/audit", `{"event":"Bad Name","outcome":"success"}`), http.StatusBadRequest, "BAD_REQUEST")
	ev := a.auditEvents(aliceC, acme.ID).find("bastionos.audit.access_workflow.request.approved/v1", "", "")
	if ev == nil || ev.Data["module"] != "access-workflow" || ev.Actor.ID != bob.ID.String() || ev.Target["request_id"] != "req-1" {
		t.Fatalf("audit: %+v", ev)
	}
	if a.auditEvents(aliceC, acme.ID).find("bastionos.audit.admin.change/v1", "access_policy", "delete") == nil {
		t.Fatal("revocation not audited")
	}

	// Ended grants are purged a week after their end, once audited.
	ended := now.Add(-8 * 24 * time.Hour)
	if _, err := acc.CreateGrant(ctx, acme.ID, modules.AccessWorkflow, access.GrantInput{User: bob.ID, Account: webAccount,
		Actions: []string{"connect"}, ValidFrom: &ended, ValidUntil: ended.Add(time.Hour), Reference: "req-old"}, ended); err != nil {
		t.Fatal(err)
	}
	n, err := acc.PurgeEndedGrants(ctx, now.Add(-access.GrantPurgeAfter))
	if err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if a.auditEvents(aliceC, acme.ID).find("bastionos.audit.admin.change/v1", "access_policy", "purge_ended_grants") == nil {
		t.Fatal("purge not audited")
	}
}
