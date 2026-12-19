// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// TestComplianceModuleAPI covers what Compliance Center asks of the core
// (ADR-0079): the entitlements a recertification reviews, revoking them
// as members whose rights are checked again, and the facts of an
// evidence pack.
func TestComplianceModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgOperator)
	bob := a.user(acme.ID, "bob", authz.RoleOrgAuditor)
	carol := a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	dave := a.user(acme.ID, "dave", authz.RoleOrgAccessManager)
	carolS := a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := carolS.do(http.MethodPost, base+"/groups", `{"name":"ops"}`)
	expect(t, rec, http.StatusCreated, "")
	ops := decodeID(t, rec.Body.String())
	expect(t, carolS.do(http.MethodPut, base+"/groups/"+ops.String()+"/members/"+alice.ID.String(), ""), http.StatusNoContent, "")
	expect(t, carolS.do(http.MethodPut, base+"/groups/"+ops.String()+"/members/"+bob.ID.String(), ""), http.StatusNoContent, "")
	rec = carolS.do(http.MethodPost, base+"/nodes", `{"name":"Paris"}`)
	expect(t, rec, http.StatusCreated, "")
	node := decodeID(t, rec.Body.String())
	rec = carolS.do(http.MethodPost, base+"/access-policies",
		`{"name":"paris ssh","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`","`+bob.ID.String()+`"]},"targets":{"nodes":["`+node.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	policy := decodeID(t, rec.Body.String())

	lic := entitledModules{"compliance-center": true}
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Authz: a.authz, Roles: a.authz, Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	cc := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/compliance-center", org: acme.ID}
	other := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/infrastructure-discovery", org: acme.ID}

	list := func(q string) moduleapi.EntitlementPage {
		t.Helper()
		rec := cc.do(http.MethodPost, "/entitlements", q)
		expect(t, rec, http.StatusOK, "")
		return decode[moduleapi.EntitlementPage](t, rec)
	}
	// Only Compliance Center lists, and only known kinds.
	expect(t, other.do(http.MethodPost, "/entitlements", `{"kind":"role"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, cc.do(http.MethodPost, "/entitlements", `{"kind":"secret"}`), http.StatusBadRequest, "")
	expect(t, cc.do(http.MethodPost, "/entitlements", `{"kind":"role","target_ids":["`+ops.String()+`"]}`), http.StatusBadRequest, "")
	expect(t, cc.do(http.MethodPost, "/entitlements", `{"kind":"group","after":"nope"}`), http.StatusBadRequest, "")

	// Roles held directly, a page at a time.
	roles := list(`{"kind":"role","limit":3}`)
	if len(roles.Items) != 3 || roles.Next == "" {
		t.Fatalf("roles: %+v", roles)
	}
	b, _ := json.Marshal(moduleapi.EntitlementQuery{Kind: "role", After: roles.Next, Limit: 3})
	rest := list(string(b))
	if len(rest.Items) != 1 || rest.Next != "" {
		t.Fatalf("roles, page 2: %+v", rest)
	}
	var aliceRole moduleapi.Entitlement
	for _, e := range append(roles.Items, rest.Items...) {
		if e.User == alice.ID {
			aliceRole = e
		}
	}
	if aliceRole.TargetName != "org_operator" || aliceRole.Username != "alice" || aliceRole.UserStatus != "active" {
		t.Fatalf("alice's role: %+v", aliceRole)
	}
	groups := list(`{"kind":"group","target_ids":["` + ops.String() + `"]}`)
	if len(groups.Items) != 2 || groups.Items[0].Source != "manual" || groups.Items[0].TargetName != "ops" {
		t.Fatalf("groups: %+v", groups)
	}
	policies := list(`{"kind":"policy"}`)
	if len(policies.Items) != 2 || policies.Items[0].Target != policy || policies.Items[0].TargetName != "paris ssh" {
		t.Fatalf("policies: %+v", policies)
	}

	revoke := func(kind string, user, target, owner, reviewer uuid.UUID, source string) *http.Response {
		t.Helper()
		b, _ := json.Marshal(moduleapi.Revocation{Kind: kind, User: user, Target: target, Source: source, Owner: owner, Reviewer: reviewer})
		return cc.do(http.MethodPost, "/entitlements/revoke", string(b)).Result()
	}
	outcome := func(r *http.Response) string {
		t.Helper()
		var o moduleapi.Revoked
		if r.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(r.Body)
			t.Fatalf("revoke: %d %s", r.StatusCode, body)
		}
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			t.Fatal(err)
		}
		return o.Outcome
	}
	status := func(r *http.Response, want int, code string) {
		t.Helper()
		body, _ := io.ReadAll(r.Body)
		if r.StatusCode != want || !strings.Contains(string(body), code) {
			t.Fatalf("revoke: %d %s, want %d %s", r.StatusCode, body, want, code)
		}
	}
	// The owner must manage compliance and be allowed to change what is
	// revoked: an auditor reads packs but revokes nothing; an access
	// manager changes groups and policies but not roles.
	status(revoke("group", alice.ID, ops, bob.ID, dave.ID, "manual"), http.StatusForbidden, "OWNER_NOT_ALLOWED")
	status(revoke("role", alice.ID, aliceRole.Target, dave.ID, dave.ID, ""), http.StatusForbidden, "OWNER_NOT_ALLOWED")
	status(revoke("group", alice.ID, ops, uuid.New(), dave.ID, "manual"), http.StatusForbidden, "OWNER_NOT_ALLOWED")
	status(revoke("group", alice.ID, ops, dave.ID, uuid.New(), "manual"), http.StatusForbidden, "REVIEWER_NOT_ALLOWED")
	status(revoke("vault", alice.ID, ops, dave.ID, dave.ID, ""), http.StatusBadRequest, "")

	// A group membership, a policy subject and a role go; the reviewer is
	// the actor of each change.
	if o := outcome(revoke("group", alice.ID, ops, dave.ID, bob.ID, "manual")); o != "revoked" {
		t.Fatalf("group: %s", o)
	}
	if o := outcome(revoke("group", alice.ID, ops, dave.ID, bob.ID, "manual")); o != "absent" {
		t.Fatalf("group again: %s", o)
	}
	if o := outcome(revoke("group", bob.ID, ops, dave.ID, alice.ID, "directory")); o != "manual" {
		t.Fatalf("directory group: %s", o)
	}
	if o := outcome(revoke("policy", bob.ID, policy, dave.ID, alice.ID, "")); o != "revoked" {
		t.Fatalf("policy: %s", o)
	}
	if o := outcome(revoke("policy", bob.ID, policy, dave.ID, alice.ID, "")); o != "absent" {
		t.Fatalf("policy again: %s", o)
	}
	// A binding that is someone else's is not revoked through this user.
	if o := outcome(revoke("role", bob.ID, aliceRole.Target, carol.ID, carol.ID, "")); o != "absent" {
		t.Fatalf("someone else's role: %s", o)
	}
	if o := outcome(revoke("role", alice.ID, aliceRole.Target, carol.ID, bob.ID, "")); o != "revoked" {
		t.Fatalf("role: %s", o)
	}
	if left := list(`{"kind":"policy"}`); len(left.Items) != 1 || left.Items[0].User != alice.ID {
		t.Fatalf("policies left: %+v", left)
	}
	// A policy turned into a deny since it was listed grants nothing:
	// its subject stays, a restriction is never lifted.
	if err := a.db.InOrg(t.Context(), acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "UPDATE access_policies SET effect = 'deny' WHERE id = $1", policy)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if o := outcome(revoke("policy", alice.ID, policy, dave.ID, bob.ID, "")); o != "absent" {
		t.Fatalf("deny policy: %s", o)
	}
	var still bool
	if err := a.db.InOrg(t.Context(), acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT EXISTS (SELECT 1 FROM access_policy_subjects WHERE policy_id = $1 AND user_id = $2)", policy, alice.ID).Scan(&still)
	}); err != nil || !still {
		t.Fatalf("deny subject removed: %v %v", still, err)
	}
	if err := a.db.InOrg(t.Context(), acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "UPDATE access_policies SET effect = 'allow' WHERE id = $1", policy)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec = carolS.do(http.MethodGet, base+"/audit-events?category=admin&limit=20", "")
	expect(t, rec, http.StatusOK, "")
	if s := rec.Body.String(); !strings.Contains(s, `"remove_user"`) || !strings.Contains(s, `"unbind"`) || !strings.Contains(s, `"bob"`) {
		t.Fatalf("audit: %s", s)
	}

	// Once the license ends, nothing is revoked any more.
	delete(lic, "compliance-center")
	status(revoke("policy", alice.ID, policy, dave.ID, bob.ID, ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, cc.do(http.MethodPost, "/entitlements", `{"kind":"role"}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, cc.do(http.MethodGet, "/evidence", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, cc.do(http.MethodGet, "/evidence/members", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	lic["compliance-center"] = true

	// Evidence: counts and the exceptions, then the members page by page.
	rec = cc.do(http.MethodGet, "/evidence", "")
	expect(t, rec, http.StatusOK, "")
	ev := decode[moduleapi.Evidence](t, rec)
	if ev.OrgSlug != "acme" || ev.Members.Total != 4 || ev.Members.WithoutMFA != 4 || ev.Administrators.Total != 1 || ev.Administrators.WithoutMFA != 1 ||
		ev.Groups.Total != 1 || ev.Groups.Memberships != 1 || ev.Policies.Total != 1 || ev.Policies.WithoutEnd != 1 || ev.Policies.DirectUsers != 1 {
		t.Fatalf("evidence: %s", rec.Body)
	}
	expect(t, other.do(http.MethodGet, "/evidence", ""), http.StatusForbidden, "FORBIDDEN")
	rec = cc.do(http.MethodGet, "/evidence/members?limit=3", "")
	expect(t, rec, http.StatusOK, "")
	page := decode[moduleapi.EvidenceMemberPage](t, rec)
	if len(page.Items) != 3 || page.Next == "" || page.Items[0].Source != "local" {
		t.Fatalf("members: %s", rec.Body)
	}
	rec = cc.do(http.MethodGet, "/evidence/members?limit=3&after="+page.Next, "")
	expect(t, rec, http.StatusOK, "")
	if last := decode[moduleapi.EvidenceMemberPage](t, rec); len(last.Items) != 1 || last.Next != "" {
		t.Fatalf("members, page 2: %s", rec.Body)
	}
	for _, m := range page.Items {
		if m.ID == carol.ID && (len(m.Roles) != 1 || m.Roles[0] != "org_admin") {
			t.Fatalf("carol: %+v", m)
		}
	}
	expect(t, cc.do(http.MethodGet, "/evidence/members?limit=501", ""), http.StatusBadRequest, "")
}

// TestComplianceOperations: the console's Compliance Center operations,
// forwarded with the caller's compliance permissions. A campaign's
// reviewers are any members, so reading a campaign, its items and deciding
// reach the module, which checks them; launching, deciding, making a pack
// and scheduling need the module entitled, ending a campaign and stopping
// the schedule do not. A pack is downloaded with the digest of its bytes.
func TestComplianceOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	a.user(acme.ID, "dave", authz.RoleOrgAuditor)
	aliceC, bobC, daveC := a.login("alice"), a.login("bob"), a.login("dave")
	base := "/api/v1/orgs/" + acme.ID.String()
	module := "/module/v1/orgs/" + acme.ID.String()
	fake := newFakeModule(t)
	a.srv.Modules = fake.modules
	// This license does not entitle Compliance Center.
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)

	campaign := `{"name":"Q4","kinds":["role"],"reviewer_ids":["` + uuid.NewString() + `"],"due_at":"2027-01-01T00:00:00Z","on_expiry":"keep"}`
	expect(t, bobC.do(http.MethodGet, base+"/recertification-campaigns", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, daveC.do(http.MethodPost, base+"/recertification-campaigns", campaign), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobC.do(http.MethodGet, base+"/evidence-packs", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, daveC.do(http.MethodPut, base+"/evidence-schedule", `{"interval_days":30}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodPost, base+"/recertification-campaigns", `{"name":"x","kinds":["secret"],"reviewer_ids":[],"due_at":"x","on_expiry":"keep"}`),
		http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodGet, base+"/recertification-items", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, bobC.do(http.MethodPost, base+"/recertification-items/decide", `{"item_ids":[],"decision":"keep"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, daveC.do(http.MethodGet, base+"/recertification-campaigns?status=open&limit=5", ""), http.StatusOK, "")
	r, _ := fake.last()
	if r.URL.Path != module+"/recertification-campaigns" || r.Header.Get(modules.HeaderPermissions) != "compliance:read" ||
		r.URL.Query().Get("status") != "open" || r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	id := uuid.NewString()
	// A reviewer holds no compliance permission: the module decides.
	expect(t, bobC.do(http.MethodGet, base+"/recertification-reviews", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/recertification-reviews" || r.Header.Get(modules.HeaderPermissions) != "" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	expect(t, bobC.do(http.MethodGet, base+"/recertification-campaigns/"+id, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/recertification-campaigns/"+id {
		t.Fatalf("forwarded: %s", r.URL)
	}
	expect(t, bobC.do(http.MethodGet, base+"/recertification-items?campaign_id="+id+"&decision=pending&kind=group&q=ops", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/recertification-items" || r.URL.Query().Get("campaign_id") != id ||
		r.URL.Query().Get("decision") != "pending" || r.URL.Query().Get("kind") != "group" || r.URL.Query().Get("q") != "ops" {
		t.Fatalf("forwarded: %s", r.URL)
	}
	expect(t, aliceC.do(http.MethodGet, base+"/evidence-packs/"+id, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/evidence-packs/"+id || r.Header.Get(modules.HeaderPermissions) != "compliance:read,compliance:manage,recordings:export" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}

	// The download: an attachment, with the digest of what is sent.
	pack := `{"format":"bastionos-evidence-pack/v1"}`
	fake.set(http.StatusOK, "application/json", pack)
	rec := daveC.do(http.MethodGet, base+"/evidence-packs/"+id+"/content", "")
	expect(t, rec, http.StatusOK, "")
	sum := sha256.Sum256([]byte(pack))
	if rec.Body.String() != pack || rec.Header().Get("X-Content-SHA256") != hex.EncodeToString(sum[:]) ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="evidence-pack-`+id+`.json"` || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("content: %v %s", rec.Header(), rec.Body)
	}
	fake.set(http.StatusNotFound, "application/problem+json", `{"type":"about:blank","title":"Not found","status":404,"code":"NOT_FOUND"}`)
	rec = daveC.do(http.MethodGet, base+"/evidence-packs/"+id+"/content", "")
	expect(t, rec, http.StatusNotFound, "NOT_FOUND")
	if rec.Header().Get("Content-Disposition") != "" {
		t.Fatal("a refusal served as a download")
	}

	// Not entitled: nothing new, but a campaign ends and the schedule stops.
	calls := fake.calls()
	expect(t, aliceC.do(http.MethodPost, base+"/recertification-campaigns", campaign), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, bobC.do(http.MethodPost, base+"/recertification-items/decide", `{"item_ids":["`+id+`"],"decision":"revoke"}`),
		http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/evidence-packs", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPut, base+"/evidence-schedule", `{"interval_days":30}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	if fake.calls() != calls {
		t.Fatal("an operation not entitled reached the module")
	}
	fake.set(http.StatusOK, "application/json", `{}`)
	expect(t, aliceC.do(http.MethodPost, base+"/recertification-campaigns/"+id+"/close", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.Method != http.MethodPost || r.URL.Path != module+"/recertification-campaigns/"+id+"/close" {
		t.Fatalf("forwarded: %s %s", r.Method, r.URL)
	}
	fake.set(http.StatusNoContent, "application/json", ``)
	expect(t, aliceC.do(http.MethodDelete, base+"/evidence-schedule", ""), http.StatusNoContent, "")
	if r, _ = fake.last(); r.Method != http.MethodDelete || r.URL.Path != module+"/evidence-schedule" {
		t.Fatalf("forwarded: %s %s", r.Method, r.URL)
	}
}
