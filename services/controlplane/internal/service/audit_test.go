// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

type auditPage struct {
	Items []struct {
		Hash     string         `json:"hash"`
		Envelope audit.Envelope `json:"envelope"`
	} `json:"items"`
	NextCursor string `json:"next_cursor"`
}

func (a *testAPI) auditEvents(s *session, org uuid.UUID) auditPage {
	a.t.Helper()
	rec := s.do(http.MethodGet, "/api/v1/orgs/"+org.String()+"/audit-events?limit=500", "")
	expect(a.t, rec, http.StatusOK, "")
	var p auditPage
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		a.t.Fatal(err)
	}
	return p
}

// find returns the newest event matching schema and, for admin changes,
// resource and action.
func (p auditPage) find(schema, resource, action string) *audit.Envelope {
	for i := range p.Items {
		e := &p.Items[i].Envelope
		if e.Schema == schema && (resource == "" || (e.Data["resource"] == resource && e.Data["action"] == action)) {
			return e
		}
	}
	return nil
}

// Every authentication and administrative change leaves a chained audit
// event, attributed to its actor and readable by auditors only.
func TestAuditTrail(t *testing.T) {
	a := newTestAPI(t)
	a.multiOrg()
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	root := a.login("root")
	if rec := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"root","password":"wrong password!"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", rec.Code)
	}
	if rec := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"nobody","password":"wrong password!"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown login: %d", rec.Code)
	}
	rec := root.do(http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`)
	expect(t, rec, http.StatusCreated, "")
	var org struct{ ID uuid.UUID }
	_ = json.Unmarshal(rec.Body.Bytes(), &org)
	bob := a.user(org.ID, "bob", "")
	rec = root.do(http.MethodPost, "/api/v1/orgs/"+org.ID.String()+"/role-bindings", `{"role":"org_auditor","user_id":"`+bob.ID.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	var binding struct{ ID uuid.UUID }
	_ = json.Unmarshal(rec.Body.Bytes(), &binding)
	expect(t, root.do(http.MethodDelete, "/api/v1/orgs/"+org.ID.String()+"/role-bindings/"+binding.ID.String(), ""), http.StatusNoContent, "")
	if _, err := a.iam.SetUserStatus(t.Context(), bob.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	expect(t, root.do(http.MethodPost, "/api/v1/auth/logout", ""), http.StatusNoContent, "")
	root = a.login("root")

	sys := a.auditEvents(root, store.SystemOrgID)
	for _, c := range []struct{ schema, resource, action string }{
		{audit.LoginSucceeded, "", ""},
		{audit.LoginFailed, "", ""},
		{audit.Logout, "", ""},
		{audit.AdminChange, "organization", "create"},
		{audit.AdminChange, "user", "create"},
		{audit.AdminChange, "user", "set_password"},
		{audit.AdminChange, "user", "set_status"},
	} {
		if sys.find(c.schema, c.resource, c.action) == nil {
			t.Errorf("no %s %s %s in the system organization", c.schema, c.resource, c.action)
		}
	}
	if e := sys.find(audit.AdminChange, "organization", "create"); e != nil && (e.Actor.Display != "root" || e.Actor.Type != audit.ActorUser) {
		t.Errorf("organization creation actor: %+v", e.Actor)
	}
	failed := 0
	for _, it := range sys.Items {
		if it.Envelope.Schema == audit.LoginFailed {
			failed++
			if it.Envelope.Outcome != audit.Failure || it.Envelope.Data["reason"] == nil {
				t.Errorf("failed login event: %+v", it.Envelope)
			}
			// A wrong password is recorded with the counter it changed.
			if it.Envelope.Data["reason"] == "wrong_password" && (it.Envelope.Data["locked"] != false || it.Envelope.Actor.Display != "root") {
				t.Errorf("wrong password event: %+v", it.Envelope)
			}
		}
	}
	if failed != 2 {
		t.Errorf("%d failed logins audited, want 2", failed)
	}

	acme := a.auditEvents(root, org.ID)
	for _, action := range []string{"bind", "unbind"} {
		e := acme.find(audit.AdminChange, "role_binding", action)
		if e == nil || e.Data["role"] != "org_auditor" || e.Data["user_id"] != bob.ID.String() || e.Actor.Display != "root" {
			t.Errorf("role %s: %+v", action, e)
		}
	}
	if acme.find(audit.AdminChange, "member", "add") == nil {
		t.Error("no member add event")
	}
	// Both chains verify; nothing secret was recorded.
	for _, o := range []uuid.UUID{store.SystemOrgID, org.ID} {
		if _, err := audit.Verify(t.Context(), a.db, o); err != nil {
			t.Error(err)
		}
	}
	raw := a.do(root, http.MethodGet, "/api/v1/orgs/"+store.SystemOrgID.String()+"/audit-events?limit=500", "", nil).Body.String()
	for _, secret := range []string{"password of root", "wrong password!", root.csrf, root.cookie.Value} {
		if secret != "" && contains(raw, secret) {
			t.Errorf("audit trail contains %q", secret)
		}
	}

	// Paging, and readers only.
	if p := a.auditEvents(root, org.ID); len(p.Items) < 3 {
		t.Fatalf("acme events: %d", len(p.Items))
	}
	expect(t, root.do(http.MethodGet, "/api/v1/orgs/"+org.ID.String()+"/audit-events?limit=1&cursor=x", ""), http.StatusBadRequest, "")
	page := root.do(http.MethodGet, "/api/v1/orgs/"+org.ID.String()+"/audit-events?limit=1", "")
	var p1 auditPage
	_ = json.Unmarshal(page.Body.Bytes(), &p1)
	if len(p1.Items) != 1 || p1.NextCursor == "" {
		t.Fatalf("page 1: %s", page.Body)
	}
	a.user(org.ID, "carol", "")
	carol := a.login("carol")
	expect(t, carol.do(http.MethodGet, "/api/v1/orgs/"+org.ID.String()+"/audit-events", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, carol.do(http.MethodGet, "/api/v1/orgs/"+store.SystemOrgID.String()+"/audit-events", ""), http.StatusNotFound, "")
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestAuditSearch(t *testing.T) {
	a := newTestAPI(t)
	rootUser := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	root := a.login("root")
	if rec := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"root","password":"wrong password!"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", rec.Code)
	}
	path := "/api/v1/orgs/" + store.SystemOrgID.String() + "/audit-events"
	list := func(q string) auditPage {
		t.Helper()
		rec := root.do(http.MethodGet, path+q, "")
		expect(t, rec, http.StatusOK, "")
		var p auditPage
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, it := range list("?category=auth&outcome=failure").Items {
		if it.Envelope.Schema != audit.LoginFailed {
			t.Errorf("auth failures: %s", it.Envelope.Schema)
		}
	}
	if n := len(list("?category=auth&outcome=failure").Items); n != 1 {
		t.Errorf("%d auth failures, want 1", n)
	}
	for _, it := range list("?category=admin&actor=" + rootUser.ID.String()).Items {
		if it.Envelope.Schema != audit.AdminChange || it.Envelope.Actor.ID != rootUser.ID.String() {
			t.Errorf("root's changes: %+v", it.Envelope)
		}
	}
	if n := len(list("?from=2999-01-01T00:00:00Z").Items); n != 0 {
		t.Errorf("events in the future: %d", n)
	}
	expect(t, root.do(http.MethodGet, path+"?category=nope", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, root.do(http.MethodGet, path+"?from=2026-11-18T10:00:00Z&until=2026-11-18T09:00:00Z", ""), http.StatusBadRequest, "VALIDATION_FAILED")
}
