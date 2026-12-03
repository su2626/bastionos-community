// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestSecurityModuleAPI covers what Security Intelligence reads of the
// core (ADR-0087): the organizations (system organization only), each
// one's sign-ins and access decisions in the order of its chain, and its
// accounts' facts, never a secret.
func TestSecurityModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	aliceS := a.login("alice")
	// A failed sign-in, of a name nobody has.
	a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"mallory","password":"guess"}`, nil)
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password","privileged":true}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"deploy","credential_type":"ssh_key"}`)
	expect(t, rec, http.StatusCreated, "")
	deploy := decodeID(t, rec.Body.String())
	// A decision, as the connection service records it, and a connection
	// started with root.
	actor := audit.UserActor(alice.ID, "alice")
	if err := audit.Write(ctx, a.db, audit.Event{Schema: "bastionos.audit.access.decision/v1", Org: acme.ID, Actor: &actor,
		Target: map[string]string{"account_id": root.String(), "protocol": "ssh"}, Outcome: audit.Failure,
		Data: map[string]any{"allowed": false, "reason": "no_matching_policy", "source_ip": "198.51.100.7"}}); err != nil {
		t.Fatal(err)
	}
	used := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		// A secret held for root (in OpenBao: only its reference here).
		if _, err := tx.Exec(ctx, "UPDATE accounts SET secret_ref = $3, secret_updated_at = now() WHERE org_id = $1 AND id = $2",
			acme.ID, root, "orgs/"+acme.ID.String()+"/accounts/"+root.String()+"@1"); err != nil {
			return err
		}
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, expires_at)
			VALUES ($1, $2, $3, $4, $5, 'ssh', 'gw-1', $6)`, id, acme.ID, alice.ID, asset, root, used.Add(8*time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE connections SET status = 'active', started_at = $3 WHERE org_id = $1 AND id = $2", acme.ID, id, used)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	handler := func(lic entitledModules) *http.ServeMux {
		mux := http.NewServeMux()
		(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Authz: a.authz, Roles: a.authz, Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mux)
		return mux
	}
	mux := handler(entitledModules{"security-intelligence": true})
	peer := "spiffe://bastionos/module/security-intelligence"
	sys := &moduleClient{t: t, mux: mux, peer: peer, org: store.SystemOrgID}
	inAcme := &moduleClient{t: t, mux: mux, peer: peer, org: acme.ID}
	other := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/operations-ha", org: acme.ID}

	// Only Security Intelligence; the organizations from the system one.
	expect(t, other.do(http.MethodGet, "/security/activity?after=0", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, inAcme.do(http.MethodGet, "/security/organizations", ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, inAcme.do(http.MethodGet, "/security/activity", ""), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, inAcme.do(http.MethodGet, "/security/activity?after=0&limit=0", ""), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, inAcme.do(http.MethodGet, "/security/accounts?after=nope", ""), http.StatusBadRequest, "BAD_REQUEST")
	notEntitled := &moduleClient{t: t, mux: handler(entitledModules{}), peer: peer, org: acme.ID}
	expect(t, notEntitled.do(http.MethodGet, "/security/activity?after=0", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, notEntitled.do(http.MethodGet, "/security/accounts", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")

	rec = sys.do(http.MethodGet, "/security/organizations", "")
	expect(t, rec, http.StatusOK, "")
	orgs := decode[struct{ Items []moduleapi.SecurityOrg }](t, rec).Items
	found := false
	for _, o := range orgs {
		found = found || (o.ID == acme.ID && o.Slug == "acme" && o.Name == "Acme" && o.Status == "active")
	}
	if !found {
		t.Fatalf("organizations: %+v", orgs)
	}

	// Sign-ins in the system organization: alice's, and the failure.
	rec = sys.do(http.MethodGet, "/security/activity?after=0", "")
	expect(t, rec, http.StatusOK, "")
	page := decode[moduleapi.ActivityPage](t, rec)
	var in, failed *moduleapi.Activity
	for i, x := range page.Items {
		switch {
		case x.Kind == moduleapi.ActivitySignIn && x.Username == "alice":
			in = &page.Items[i]
		case x.Kind == moduleapi.ActivitySignInFailed && x.Username == "mallory":
			failed = &page.Items[i]
		}
	}
	if in == nil || in.UserID == nil || *in.UserID != alice.ID || in.Outcome != "success" || in.Time.IsZero() {
		t.Fatalf("sign-in: %+v", page.Items)
	}
	if failed == nil || failed.UserID != nil || failed.Reason == "" || failed.Outcome != "failure" {
		t.Fatalf("failure: %+v", page.Items)
	}
	if page.More || page.Next < in.Seq {
		t.Fatalf("page: next %d more %v", page.Next, page.More)
	}
	// Read on from where it stopped: nothing new.
	rec = sys.do(http.MethodGet, "/security/activity?after="+strconv.FormatInt(page.Next, 10), "")
	if p := decode[moduleapi.ActivityPage](t, rec); len(p.Items) != 0 || p.Next != page.Next || p.More {
		t.Fatalf("after the last: %+v", p)
	}

	// The organization's chain: the account and asset changes are looked
	// at and left out; the decision is given, named.
	rec = inAcme.do(http.MethodGet, "/security/activity?after=0&limit=2", "")
	first := decode[moduleapi.ActivityPage](t, rec)
	if !first.More || first.Next != 2 {
		t.Fatalf("first page: %+v", first)
	}
	var decisions []moduleapi.Activity
	after := int64(0)
	for range 50 {
		rec = inAcme.do(http.MethodGet, "/security/activity?after="+strconv.FormatInt(after, 10)+"&limit=2", "")
		p := decode[moduleapi.ActivityPage](t, rec)
		decisions = append(decisions, p.Items...)
		after = p.Next
		if !p.More {
			break
		}
	}
	if len(decisions) != 1 {
		t.Fatalf("decisions: %+v", decisions)
	}
	d := decisions[0]
	if d.Kind != moduleapi.ActivityAccess || d.Outcome != "failure" || d.AccountID == nil || *d.AccountID != root ||
		d.Account != "root" || d.Asset != "web-01" || !d.Privileged || d.Protocol != "ssh" || d.Reason != "no_matching_policy" ||
		d.SourceIP != "198.51.100.7" || d.Username != "alice" {
		t.Fatalf("decision: %+v", d)
	}

	// Accounts by ID, a page at a time, with their last use; never a secret.
	rec = inAcme.do(http.MethodGet, "/security/accounts?limit=1", "")
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), "@1") || strings.Contains(rec.Body.String(), "secret_ref") {
		t.Fatalf("a secret is given: %s", rec.Body)
	}
	p1 := decode[moduleapi.SecurityAccountPage](t, rec)
	if len(p1.Items) != 1 || p1.Next == "" {
		t.Fatalf("first page: %+v", p1)
	}
	p2 := decode[moduleapi.SecurityAccountPage](t, inAcme.do(http.MethodGet, "/security/accounts?limit=1&after="+p1.Next, ""))
	if len(p2.Items) != 1 {
		t.Fatalf("second page: %+v", p2)
	}
	if p3 := decode[moduleapi.SecurityAccountPage](t, inAcme.do(http.MethodGet, "/security/accounts?limit=1&after="+p2.Items[0].ID.String(), "")); len(p3.Items) != 0 || p3.Next != "" {
		t.Fatalf("past the last: %+v", p3)
	}
	got := map[uuid.UUID]moduleapi.SecurityAccount{p1.Items[0].ID: p1.Items[0], p2.Items[0].ID: p2.Items[0]}
	r, k := got[root], got[deploy]
	if r.Username != "root" || r.Asset != "web-01" || !r.Privileged || r.CredentialType != "password" || r.Status != "active" ||
		!r.HasSecret || r.SecretUpdatedAt == nil || r.LastUsedAt == nil || !r.LastUsedAt.Equal(used) || r.CreatedAt.IsZero() {
		t.Fatalf("root: %+v", r)
	}
	if k.Username != "deploy" || k.Privileged || k.HasSecret || k.SecretUpdatedAt != nil || k.LastUsedAt != nil {
		t.Fatalf("deploy: %+v", k)
	}

	// Its findings' changes are audited in the organization, as its own.
	expect(t, inAcme.do(http.MethodPost, "/audit", `{"event":"finding.updated","actor":{"id":"`+alice.ID.String()+`","name":"alice"},"outcome":"success","target":{"finding_id":"`+uuid.NewString()+`"}}`),
		http.StatusNoContent, "")
	var schema string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT schema FROM audit_events WHERE org_id = $1 ORDER BY seq DESC LIMIT 1", acme.ID).Scan(&schema)
	}); err != nil || schema != "bastionos.audit.security_intelligence.finding.updated/v1" {
		t.Fatalf("audit: %q %v", schema, err)
	}
}

// TestSecurityOperations (ADR-0087): the console's Security Intelligence
// operations are forwarded with the caller's security permissions;
// nothing needs the module entitled now.
func TestSecurityOperations(t *testing.T) {
	a := newTestAPI(t)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	a.user(acme.ID, "otto", authz.RoleOrgOperator)
	a.user(acme.ID, "rita", authz.RoleOrgResponder)
	aliceC, audreyC, ottoC, ritaC := a.login("alice"), a.login("audrey"), a.login("otto"), a.login("rita")
	fake := newFakeModule(t)
	fake.also(modules.SecurityIntelligence)
	a.srv.Modules = fake.modules
	// This license does not entitle Security Intelligence: reading and
	// closing findings stay open.
	a.srv.License = testLicense(t, a, "pro-active", root.ID)
	module := "/module/v1/orgs/" + acme.ID.String() + "/security"
	base := "/api/v1/orgs/" + acme.ID.String() + "/security"
	id := uuid.NewString()

	expect(t, ottoC.do(http.MethodGet, base+"/findings", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, audreyC.do(http.MethodPost, base+"/findings/"+id+"/status", `{"status":"resolved"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodGet, base+"/findings?rule=meteor", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodPost, base+"/findings/"+id+"/status", `{"status":"gone"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusOK, "application/json", `{"open":{},"acknowledged":0,"rules":{}}`)
	expect(t, audreyC.do(http.MethodGet, base+"/summary", ""), http.StatusOK, "")
	r, _ := fake.last()
	if r.URL.Path != module+"/summary" || r.Header.Get(modules.HeaderPermissions) != "security:read" || r.Header.Get(modules.HeaderOrg) != acme.ID.String() {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, audreyC.do(http.MethodGet, base+"/findings?status=open&severity=high&rule=sign_in_spray&limit=5", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/findings" || r.URL.Query().Get("status") != "open" ||
		r.URL.Query().Get("severity") != "high" || r.URL.Query().Get("rule") != "sign_in_spray" || r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s", r.URL)
	}
	fake.set(http.StatusOK, "application/json", `{}`)
	expect(t, audreyC.do(http.MethodGet, base+"/findings/"+id, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/findings/"+id {
		t.Fatalf("forwarded: %s", r.URL)
	}
	// A responder acts on findings, after the license too.
	expect(t, ritaC.do(http.MethodPost, base+"/findings/"+id+"/status", `{"status":"acknowledged","note":"looking"}`), http.StatusOK, "")
	r, body := fake.last()
	if r.Method != http.MethodPost || r.URL.Path != module+"/findings/"+id+"/status" || !strings.Contains(body, `"note":"looking"`) ||
		r.Header.Get(modules.HeaderPermissions) != "security:read,security:manage" {
		t.Fatalf("forwarded: %s %s %s %v", r.Method, r.URL, body, r.Header)
	}
	// The module's refusal is passed through.
	fake.set(http.StatusConflict, "application/json", `{"status":409,"code":"FINDING_RESOLVED"}`)
	expect(t, aliceC.do(http.MethodPost, base+"/findings/"+id+"/status", `{"status":"open"}`), http.StatusConflict, "FINDING_RESOLVED")
}
