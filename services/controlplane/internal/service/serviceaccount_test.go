// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestServiceAccount covers service accounts (ADR-0153): one per asset,
// privileged, never offered to a person nor opened in a session, and the
// account rotations push through, decided for the account they change.
func TestServiceAccount(t *testing.T) {
	a := newTestAPI(t)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	aliceS := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &rotationVault{wrappingVault: wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}},
		passwords: map[int]string{}, keys: map[int]string{}, destroyed: map[int]bool{}}
	a.srv.Vault = v
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Secrets, conns.Permissions = v, v, a.authz
	a.srv.Connections = conns
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}
	claim := func() gatewayapi.Grant {
		t.Helper()
		rec := gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true, AccountPush: true})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.Grant](t, rec)
	}
	finish := func(g gatewayapi.Grant) {
		t.Helper()
		expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
			http.StatusNoContent, "")
	}

	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	accounts := base + "/assets/" + asset.String() + "/accounts"
	account := func(body string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, accounts, body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}

	// A service account is privileged, with a password or a key.
	expect(t, aliceS.do(http.MethodPost, accounts, `{"username":"svc","credential_type":"password","service_account":true}`),
		http.StatusBadRequest, "SERVICE_ACCOUNT_INVALID")
	expect(t, aliceS.do(http.MethodPost, accounts, `{"username":"svc","credential_type":"token","privileged":true,"service_account":true}`),
		http.StatusBadRequest, "SERVICE_ACCOUNT_INVALID")
	svc := account(`{"username":"svc","credential_type":"password","privileged":true,"service_account":true}`)
	if !strings.Contains(aliceS.do(http.MethodGet, base+"/accounts/"+svc.String(), "").Body.String(), `"service_account":true`) {
		t.Fatal("service_account not returned")
	}
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+svc.String()+"/secret", `{"password":"svc password"}`), http.StatusNoContent, "")
	// The password alice typed is rotated at once, by the service account
	// itself, with no policy asked.
	if g := claim(); g.Username != "svc" || g.Rotation == nil || g.Rotation.Push != nil {
		t.Fatalf("rotation of the stored secret: %+v", g)
	} else {
		finish(g)
	}
	// One per asset.
	expect(t, aliceS.do(http.MethodPost, accounts, `{"username":"svc2","credential_type":"ssh_key","privileged":true,"service_account":true}`),
		http.StatusConflict, "SERVICE_ACCOUNT_EXISTS")
	ops := account(`{"username":"ops","credential_type":"password","privileged":true}`)
	expect(t, aliceS.do(http.MethodPatch, base+"/accounts/"+ops.String(), `{"service_account":true}`), http.StatusConflict, "SERVICE_ACCOUNT_EXISTS")
	// It stays privileged.
	expect(t, aliceS.do(http.MethodPatch, base+"/accounts/"+svc.String(), `{"privileged":false}`), http.StatusBadRequest, "")
	app := account(`{"username":"app","credential_type":"password"}`)

	// Alice may connect to every account of the asset, the service account
	// included by the policy's words: no policy grants it all the same.
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"web","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	rec = aliceS.do(http.MethodGet, base+"/my-access", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); strings.Contains(body, `"svc"`) || !strings.Contains(body, `"app"`) {
		t.Fatalf("my access: %s", body)
	}
	expect(t, aliceS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"svc","asset":"web-01"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, aliceS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"app","asset":"web-01"}`), http.StatusCreated, "")

	// A push through it is decided for app, which alice may connect to.
	rotations := func(id uuid.UUID) string { return base + "/accounts/" + id.String() + "/rotations" }
	rec = aliceS.do(http.MethodPost, rotations(app), `{"via_account_id":"`+svc.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	t1 := decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t1, EnforcesActions: true, Modes: true, Exec: true, Rotations: true,
		KeyRotations: true, AccountPush: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Username != "svc" || g.AccountID != svc || g.Rotation == nil || g.Rotation.Push == nil || g.Rotation.Push.AccountID != app ||
		g.Rotation.Push.ServiceAccount {
		t.Fatalf("grant: %+v (rotation %+v)", g, g.Rotation)
	}
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")

	// Module rotations through the asset's service account.
	lic := testLicense(t, a, "pro-active", alice.ID)
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: entitlements{lic}, Log: discard, Rotations: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}
	ask, _ := json.Marshal(moduleapi.RotationCreate{Account: app, User: alice.ID, Reference: "sa-1", ViaServiceAccount: true})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	if g := claim(); g.Username != "svc" || g.Rotation.Push == nil || g.Rotation.Push.Username != "app" {
		t.Fatalf("module push: %+v", g)
	} else {
		finish(g)
	}

	// Without any policy left, alice still rotates the service account
	// itself (a member who may change secrets), not app through it.
	rec = aliceS.do(http.MethodGet, base+"/access-policies", "")
	expect(t, rec, http.StatusOK, "")
	for _, p := range decode[struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}](t, rec).Items {
		expect(t, aliceS.do(http.MethodDelete, base+"/access-policies/"+p.ID.String(), ""), http.StatusNoContent, "")
	}
	expect(t, aliceS.do(http.MethodPost, rotations(app), `{"via_account_id":"`+svc.String()+`"}`), http.StatusForbidden, "ACCESS_DENIED")
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: svc, User: alice.ID, Reference: "sa-2", ViaServiceAccount: true})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	if g := claim(); g.Username != "svc" || g.Rotation.Push != nil {
		t.Fatalf("own rotation: %+v", g)
	} else {
		finish(g)
	}
	expect(t, aliceS.do(http.MethodPost, rotations(svc), `{}`), http.StatusCreated, "")

	// The catalog leaves it out unless asked.
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}]}`)
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), `"svc"`) {
		t.Fatalf("catalog: %s", rec.Body.String())
	}
	rec = sa.do(http.MethodPost, "/catalog", `{"scopes":[{"all":true}],"service_accounts":true}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"service_account":true`) {
		t.Fatalf("catalog with service accounts: %s", rec.Body.String())
	}

	// Installed through another privileged account: the gateway is told to
	// grant it sudo.
	rec = aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-02","address":"10.0.0.2","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web2 := decodeID(t, rec.Body.String())
	acc2 := func(body string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets/"+web2.String()+"/accounts", body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	root := acc2(`{"username":"root","credential_type":"password","privileged":true}`)
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+root.String()+"/secret", `{"password":"root password"}`), http.StatusNoContent, "")
	svc2 := acc2(`{"username":"bastionos","credential_type":"ssh_key","privileged":true,"service_account":true}`)
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"root","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"accounts":["`+root.String()+`"]}}`),
		http.StatusCreated, "")
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: svc2, User: alice.ID, Reference: "install", Via: root, Create: true})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	if g := claim(); g.Username != "root" || g.Rotation.Push == nil || !g.Rotation.Push.ServiceAccount || !g.Rotation.Push.Create ||
		g.Rotation.Push.Username != "bastionos" {
		t.Fatalf("install: %+v", g.Rotation.Push)
	} else {
		finish(g)
	}

	// On a server that trusts the organization's SSH authority, the
	// service account signs in with a certificate issued for each
	// connection (ADR-0120): nothing of its own to store or rotate.
	rec = aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-03","address":"10.0.0.3","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web3 := decodeID(t, rec.Body.String())
	acc3 := func(body string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets/"+web3.String()+"/accounts", body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	cert := acc3(`{"username":"bastionos","credential_type":"certificate","privileged":true,"service_account":true}`)
	app3 := acc3(`{"username":"app","credential_type":"password"}`)
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"web-03","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"accounts":["`+app3.String()+`"]}}`),
		http.StatusCreated, "")
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: app3, User: alice.ID, Reference: "cert", ViaServiceAccount: true})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusCreated, "")
	rec = aliceS.do(http.MethodGet, rotations(app3), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"via_account_id":"`+cert.String()+`"`) {
		t.Fatalf("push through the certificate service account: %s", rec.Body.String())
	}
}
