// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// TestComplianceReportModuleAPI covers what a monthly compliance report
// asks of the core (ADR-0124): who may open what, with the policies and
// the last use of each account, and the connections of a period.
func TestComplianceReportModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgOperator)
	bob := a.user(acme.ID, "bob", authz.RoleOrgOperator)
	a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	carolS := a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := carolS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = carolS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password","privileged":true}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = carolS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"deploy","credential_type":"ssh_key"}`)
	expect(t, rec, http.StatusCreated, "")
	expect(t, carolS.do(http.MethodPost, base+"/access-policies",
		`{"name":"web admins","effect":"allow","actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	// Bob only from the office: the gateways refuse him elsewhere, the
	// report lists the access as conditional.
	expect(t, carolS.do(http.MethodPost, base+"/access-policies",
		`{"name":"office root","effect":"allow","actions":["connect"],"source_cidrs":["192.168.0.0/16"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"accounts":["`+root.String()+`"]}}`),
		http.StatusCreated, "")

	used := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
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

	lic := entitledModules{"compliance-center": true}
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Authz: a.authz, Roles: a.authz, Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	cc := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/compliance-center", org: acme.ID}
	other := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/security-intelligence", org: acme.ID}

	expect(t, other.do(http.MethodGet, "/evidence/access", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, cc.do(http.MethodGet, "/evidence/access?limit=101", ""), http.StatusBadRequest, "")
	expect(t, cc.do(http.MethodGet, "/evidence/access?after=nope", ""), http.StatusBadRequest, "")

	members := map[uuid.UUID]moduleapi.ReachMember{}
	after := ""
	for pages := 0; ; pages++ {
		rec := cc.do(http.MethodGet, "/evidence/access?limit=2&after="+after, "")
		expect(t, rec, http.StatusOK, "")
		page := decode[moduleapi.ReachPage](t, rec)
		if page.Truncated {
			t.Fatalf("truncated: %s", rec.Body)
		}
		for _, m := range page.Items {
			members[m.ID] = m
		}
		if page.Next == "" {
			break
		}
		after = page.Next
		if pages > 3 {
			t.Fatal("pages never end")
		}
	}
	if len(members) != 3 {
		t.Fatalf("members: %+v", members)
	}
	al := members[alice.ID].Accounts
	if len(al) != 2 || al[0].Account != "deploy" || al[1].Account != "root" || !al[1].Privileged || al[1].Conditional ||
		al[1].LastUsedAt == nil || !al[1].LastUsedAt.Equal(used) || al[0].LastUsedAt != nil ||
		len(al[1].Policies) != 1 || al[1].Policies[0].Name != "web admins" || al[1].Protocols[0] != "ssh" || al[1].Actions[0] != "connect" {
		t.Fatalf("alice: %+v", al)
	}
	if bo := members[bob.ID].Accounts; len(bo) != 1 || bo[0].Account != "root" || !bo[0].Conditional {
		t.Fatalf("bob: %+v", bo)
	}

	// Connections of a period, a page at a time.
	q := "/evidence/connections?from=" + used.Add(-time.Hour).Format(time.RFC3339) + "&to=" + used.Add(time.Hour).Format(time.RFC3339)
	rec = cc.do(http.MethodGet, q, "")
	expect(t, rec, http.StatusOK, "")
	conns := decode[moduleapi.ConnectionPage](t, rec)
	if len(conns.Items) != 1 || conns.Items[0].Username != "alice" || conns.Items[0].Account != "root" || conns.Items[0].Asset != "web-01" ||
		!conns.Items[0].Privileged || !conns.Items[0].StartedAt.Equal(used) || conns.Next != "" {
		t.Fatalf("connections: %s", rec.Body)
	}
	rec = cc.do(http.MethodGet, "/evidence/connections?from="+used.Add(time.Minute).Format(time.RFC3339)+"&to="+used.Add(time.Hour).Format(time.RFC3339), "")
	if c := decode[moduleapi.ConnectionPage](t, rec); len(c.Items) != 0 {
		t.Fatalf("connections after: %s", rec.Body)
	}
	expect(t, cc.do(http.MethodGet, "/evidence/connections?from=x&to=y", ""), http.StatusBadRequest, "")
	expect(t, cc.do(http.MethodGet, q+"&after=nope", ""), http.StatusBadRequest, "")

	delete(lic, "compliance-center")
	expect(t, cc.do(http.MethodGet, "/evidence/access", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, cc.do(http.MethodGet, q, ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
}

// TestComplianceReportOperations: the console's report operations,
// forwarded to Compliance Center (ADR-0124). Reading needs
// compliance:read, making and setting compliance:manage and the module
// entitled; removing the settings stays open after expiry; a PDF is
// downloaded with the digest of its bytes.
func TestComplianceReportOperations(t *testing.T) {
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

	settings := `{"monthly":true,"language":"fr","time_zone":"Europe/Paris","work_days":[1,2,3,4,5],"work_start":"07:00","work_end":"20:00",
		"unused_days":90,"recipients":["rssi@example.com"],"attach_pdf":true}`
	expect(t, bobC.do(http.MethodGet, base+"/compliance-reports", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, daveC.do(http.MethodPost, base+"/compliance-reports", `{}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, daveC.do(http.MethodPut, base+"/compliance-report-settings", settings), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodPost, base+"/compliance-reports", `{"month":"November"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodPut, base+"/compliance-report-settings", strings.Replace(settings, `"fr"`, `"nl"`, 1)),
		http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, daveC.do(http.MethodGet, base+"/compliance-reports?limit=5", ""), http.StatusOK, "")
	r, _ := fake.last()
	if r.URL.Path != module+"/compliance-reports" || r.Header.Get(modules.HeaderPermissions) != "compliance:read" || r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	id := uuid.NewString()
	expect(t, daveC.do(http.MethodGet, base+"/compliance-reports/"+id, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/compliance-reports/"+id {
		t.Fatalf("forwarded: %s", r.URL)
	}
	expect(t, daveC.do(http.MethodGet, base+"/compliance-report-settings", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/compliance-report-settings" {
		t.Fatalf("forwarded: %s", r.URL)
	}

	// The PDF: an attachment, with the digest of what is sent.
	pdf := "%PDF-1.3 report"
	fake.set(http.StatusOK, "application/pdf", pdf)
	rec := daveC.do(http.MethodGet, base+"/compliance-reports/"+id+"/content", "")
	expect(t, rec, http.StatusOK, "")
	sum := sha256.Sum256([]byte(pdf))
	if rec.Body.String() != pdf || rec.Header().Get("X-Content-SHA256") != hex.EncodeToString(sum[:]) || rec.Header().Get("Content-Type") != "application/pdf" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="compliance-report-`+id+`.pdf"` {
		t.Fatalf("content: %v", rec.Header())
	}
	fake.set(http.StatusNotFound, "application/problem+json", `{"type":"about:blank","title":"Not found","status":404,"code":"NOT_FOUND"}`)
	rec = daveC.do(http.MethodGet, base+"/compliance-reports/"+id+"/content", "")
	expect(t, rec, http.StatusNotFound, "NOT_FOUND")
	if rec.Header().Get("Content-Disposition") != "" {
		t.Fatal("a refusal served as a download")
	}

	// Not entitled: nothing new is made or set, the settings can go.
	calls := fake.calls()
	expect(t, aliceC.do(http.MethodPost, base+"/compliance-reports", `{"month":"2026-11","send":true}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPut, base+"/compliance-report-settings", settings), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	if fake.calls() != calls {
		t.Fatal("an operation not entitled reached the module")
	}
	fake.set(http.StatusNoContent, "application/json", ``)
	expect(t, aliceC.do(http.MethodDelete, base+"/compliance-report-settings", ""), http.StatusNoContent, "")
	if r, _ = fake.last(); r.Method != http.MethodDelete || r.URL.Path != module+"/compliance-report-settings" {
		t.Fatalf("forwarded: %s %s", r.Method, r.URL)
	}
}
