// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestAccountScans covers the account scans Infrastructure Discovery asks
// for (ADR-0140): who they run as, which hosts, the gateway's claim and
// report, what the module reads, and the scans nobody claims.
func TestAccountScans(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", authz.RoleOrgAuditor)
	carol := a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	aliceS := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &rotationVault{wrappingVault: wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}},
		passwords: map[int]string{}, destroyed: map[int]bool{}}
	a.srv.Vault = v
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Secrets, conns.Permissions = v, v, a.authz
	a.srv.Connections = conns
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}
	lic := entitledModules{"infrastructure-discovery": true}
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: discard, Scans: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	id := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/infrastructure-discovery", org: acme.ID}
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}

	var assets []string
	newAccount := func(name, platform, protocol string) uuid.UUID {
		t.Helper()
		port := map[string]int{"ssh": 22, "rdp": 3389}[protocol]
		rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.1","platform":"`+platform+
			`","protocols":[{"name":"`+protocol+`","port":`+strconv.Itoa(port)+`}]}`)
		expect(t, rec, http.StatusCreated, "")
		asset := decodeID(t, rec.Body.String())
		assets = append(assets, `"`+asset.String()+`"`)
		rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		account := decodeID(t, rec.Body.String())
		expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+account.String()+"/secret", `{"password":"pw"}`), http.StatusNoContent, "")
		return account
	}
	account := newAccount("web-01", "linux", "ssh")
	windows := newAccount("win-01", "windows", "rdp")
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh","rdp"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`","`+
			bob.ID.String()+`"]},"targets":{"assets":[`+strings.Join(assets, ",")+`]}}`), http.StatusCreated, "")

	ask := func(acc, user uuid.UUID, reference string) string {
		b, _ := json.Marshal(moduleapi.AccountScanCreate{Account: acc, User: user, Reference: reference})
		return string(b)
	}
	// The catalog, open to the module, tells the platform.
	rec := id.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"protocol":"ssh"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"platform":"linux"`) {
		t.Fatalf("catalog: %s", rec.Body)
	}
	// Only Infrastructure Discovery; as a member holding accounts:write
	// whom the decision lets connect; only POSIX hosts reached by SSH.
	expect(t, sa.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "run-1")), http.StatusForbidden, "FORBIDDEN")
	expect(t, id.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "")), http.StatusBadRequest, "")
	expect(t, id.do(http.MethodPost, "/account-scans", ask(account, bob.ID, "run-1")), http.StatusForbidden, "USER_NOT_ALLOWED")
	expect(t, id.do(http.MethodPost, "/account-scans", ask(account, carol.ID, "run-1")), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, id.do(http.MethodPost, "/account-scans", ask(uuid.New(), alice.ID, "run-1")), http.StatusNotFound, "NOT_FOUND")
	expect(t, id.do(http.MethodPost, "/account-scans", ask(windows, alice.ID, "run-1")), http.StatusConflict, "NOT_SCANNABLE")

	rec = id.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "run-1"))
	expect(t, rec, http.StatusCreated, "")
	s1 := decode[moduleapi.AccountScan](t, rec)
	if s1.Status != connect.ScanPending || s1.AccountID != account || s1.UserID != alice.ID || s1.Found != nil {
		t.Fatalf("scan: %s", rec.Body)
	}
	expect(t, id.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "run-2")), http.StatusConflict, "SCAN_IN_PROGRESS")
	get := func(sid uuid.UUID) moduleapi.AccountScan {
		t.Helper()
		rec := id.do(http.MethodGet, "/account-scans/"+sid.String(), "")
		expect(t, rec, http.StatusOK, "")
		return decode[moduleapi.AccountScan](t, rec)
	}
	claim := func() *gatewayapi.Grant {
		t.Helper()
		rec := gw.post("/account-scans/claim", gatewayapi.AccountScanClaimRequest{EnforcesActions: true})
		if rec.Code == http.StatusNoContent {
			return nil
		}
		expect(t, rec, http.StatusOK, "")
		g := decode[gatewayapi.Grant](t, rec)
		return &g
	}
	g := claim()
	if g == nil || g.Mode != connect.ModeScan || g.AccountScan == nil || g.AccountScan.ID != s1.ID || g.Username != "root" ||
		g.Rotation != nil {
		t.Fatalf("claimed: %+v", g)
	}
	if claim() != nil {
		t.Fatal("claimed twice")
	}
	if s := get(s1.ID); s.Status != connect.ScanRunning || s.StartedAt == nil {
		t.Fatalf("running: %+v", s)
	}
	report := func(g *gatewayapi.Grant, outcome string, found []connect.FoundAccount) int {
		return gw.post("/connections/"+g.ID.String()+"/account-scan",
			gatewayapi.AccountScanRequest{OrgID: acme.ID, Outcome: outcome, Accounts: found}).Code
	}
	// A report that names bad accounts is refused.
	if code := report(g, connect.ScanSucceeded, []connect.FoundAccount{{Username: "bad name"}}); code != http.StatusConflict {
		t.Fatalf("bad report: %d", code)
	}
	found := []connect.FoundAccount{{Username: "root", Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}, Login: true,
		Privileged: true}, {Username: "deploy", UID: 1001, GID: 1001, Home: "/home/deploy", Shell: "/bin/sh", Groups: []string{"wheel"},
		Login: true, Privileged: true}}
	if code := report(g, connect.ScanSucceeded, found); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	if code := report(g, connect.ScanSucceeded, found); code != http.StatusConflict {
		t.Fatalf("reported twice: %d", code)
	}
	if s := get(s1.ID); s.Status != connect.ScanSucceeded || len(s.Found) != 2 || s.Found[1].Username != "deploy" || !s.Found[1].Privileged {
		t.Fatalf("succeeded: %+v", s)
	}

	// The member who lost accounts:write meanwhile no longer scans.
	rec = id.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "run-2"))
	expect(t, rec, http.StatusCreated, "")
	s2 := decode[moduleapi.AccountScan](t, rec)
	conns.Permissions = noPermissions{}
	if claim() != nil {
		t.Fatal("claimed without accounts:write")
	}
	conns.Permissions = a.authz
	if s := get(s2.ID); s.Status != connect.ScanFailed || s.Reason != connect.RotationNotAllowed {
		t.Fatalf("not allowed: %+v", s)
	}

	// Another organization's scan is not this one's.
	other, err := a.iam.CreateOrganization(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, (&moduleClient{t: t, mux: mmux, peer: id.peer, org: other.ID}).do(http.MethodGet, "/account-scans/"+s1.ID.String(), ""),
		http.StatusNotFound, "NOT_FOUND")

	// Nobody claims it: the sweep fails it.
	rec = id.do(http.MethodPost, "/account-scans", ask(account, alice.ID, "run-3"))
	expect(t, rec, http.StatusCreated, "")
	s3 := decode[moduleapi.AccountScan](t, rec)
	if err := a.db.InOrgAsOwner(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE account_scans SET created_at = created_at - interval '1 hour' WHERE id = $1", s3.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := conns.SweepAccountScans(ctx); err != nil || n != 1 {
		t.Fatalf("swept: %d %v", n, err)
	}
	if s := get(s3.ID); s.Status != connect.ScanFailed || s.Reason != "no_gateway" {
		t.Fatalf("unclaimed: %+v", s)
	}

	// Each scan's start and end are audited, with the module as actor.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	starts, ends := 0, 0
	for _, r := range recs {
		var env struct {
			Actor struct{ ID string }
			Data  map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		switch env.Data["action"] {
		case "accounts.scan":
			starts++
			if env.Actor.ID != "module/infrastructure-discovery" {
				t.Errorf("start actor: %+v", env.Actor)
			}
		case "accounts.scan.end":
			ends++
		}
	}
	if starts != 3 || ends != 3 {
		t.Fatalf("audited %d starts, %d ends", starts, ends)
	}
}
