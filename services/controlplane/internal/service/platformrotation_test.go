// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestPlatformRotation covers the rotation of Windows and database
// passwords (ADR-0139): the method each platform gets, Windows rotations
// for an SSH gateway that makes them, database rotations queued for a
// database gateway that rotates their protocol, and what is refused.
func TestPlatformRotation(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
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
	a.srv.DatabaseProtocols = true // the Enterprise build's Oracle
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	smux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(smux)
	ssh := &gatewayClient{t: t, mux: smux}
	dmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return dbGateway }}).Register(dmux)
	db := &gatewayClient{t: t, mux: dmux}
	lic := testLicense(t, a, "pro-active", alice.ID)
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: entitlements{lic}, Log: discard, Rotations: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}

	// account makes an asset of platform with an account holding a
	// password, and a policy that lets alice connect to it.
	account := func(name, platform, protocols, username string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.`+name[len(name)-1:]+`","platform":"`+platform+`","protocols":`+protocols+`}`)
		expect(t, rec, http.StatusCreated, "")
		asset := decodeID(t, rec.Body.String())
		rec = aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"`+username+`","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+id.String()+"/secret", `{"password":"first password"}`), http.StatusNoContent, "")
		expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
			`{"name":"`+name+`","effect":"allow","actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
			http.StatusCreated, "")
		return id
	}
	win := account("win-1", "windows", `[{"name":"rdp","port":3389},{"name":"ssh","port":22}]`, "Administrator")
	pg := account("pg-2", "postgresql", `[{"name":"postgresql","port":5432}]`, "app")
	ora := account("ora-3", "oracle", `[{"name":"oracle","port":1521}]`, "scott")
	red := account("redis-4", "redis", `[{"name":"redis","port":6379}]`, "default")

	moduleRotation := func(acc uuid.UUID, length int, ref string) *httpResult {
		t.Helper()
		ask, _ := json.Marshal(moduleapi.RotationCreate{Account: acc, User: alice.ID, Length: length, Reference: ref})
		rec := sa.do(http.MethodPost, "/rotations", string(ask))
		return &httpResult{code: rec.Code, body: rec.Body.String()}
	}

	// Windows by hand: refused to a gateway that would run passwd, handed
	// with its method to one that rotates Windows passwords.
	begin := func() string {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/accounts/"+win.String()+"/rotations", `{}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	terminal := gatewayapi.TerminalRequest{EnforcesActions: true, Modes: true, Exec: true, Rotations: true, KeyRotations: true, AccountPush: true}
	terminal.Ticket = begin()
	expect(t, ssh.post("/terminal", terminal), http.StatusConflict, "GATEWAY_OUTDATED")
	terminal.Ticket, terminal.WindowsRotations = begin(), true
	rec := ssh.post("/terminal", terminal)
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Rotation == nil || g.Rotation.Method != inventory.RotationWindows || g.Username != "Administrator" {
		t.Fatalf("windows grant: %+v (rotation %+v)", g, g.Rotation)
	}
	expect(t, ssh.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")

	// A database account is not rotated by hand: a schedule does it.
	expect(t, aliceS.do(http.MethodPost, base+"/accounts/"+pg.String()+"/rotations", `{}`), http.StatusConflict, "NOT_ROTATABLE")
	// Nor is a Redis account, even by a module.
	if r := moduleRotation(red, 0, "redis"); r.code != http.StatusConflict {
		t.Fatalf("redis: %d %s", r.code, r.body)
	}

	// A module's database rotation waits for a database gateway that
	// rotates its protocol; an SSH gateway never gets it.
	if r := moduleRotation(pg, 0, "pg"); r.code != http.StatusCreated {
		t.Fatalf("pg: %d %s", r.code, r.body)
	}
	all := gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true, AccountPush: true, WindowsRotations: true}
	expect(t, ssh.post("/rotations/claim", all), http.StatusNoContent, "")
	expect(t, ssh.post("/rotations/claim", gatewayapi.RotationClaimRequest{DatabaseProtocols: []string{"postgresql"}}), http.StatusBadRequest, "")
	expect(t, db.post("/rotations/claim", gatewayapi.RotationClaimRequest{DatabaseProtocols: []string{"mysql"}}), http.StatusNoContent, "")
	rec = db.post("/rotations/claim", gatewayapi.RotationClaimRequest{DatabaseProtocols: []string{"postgresql", "oracle"}})
	expect(t, rec, http.StatusOK, "")
	g = decode[gatewayapi.Grant](t, rec)
	if g.Rotation == nil || g.Rotation.Method != inventory.RotationDatabase || g.Rotation.Protocol != "postgresql" || g.Mode != connect.ModeRotate || g.Port != 5432 || g.Username != "app" {
		t.Fatalf("database grant: %+v (rotation %+v)", g, g.Rotation)
	}
	// The database gateway reports it on its connection.
	expect(t, db.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")

	// Oracle accounts are not rotated: the asset names no service.
	if r := moduleRotation(ora, 0, "ora"); r.code != http.StatusConflict {
		t.Fatalf("oracle: %d %s", r.code, r.body)
	}
	// An SSH gateway's claim never gets the Windows account's module
	// rotation without the capability, and gets it with.
	if r := moduleRotation(win, 0, "win"); r.code != http.StatusCreated {
		t.Fatalf("win: %d %s", r.code, r.body)
	}
	expect(t, db.post("/rotations/claim", gatewayapi.RotationClaimRequest{DatabaseProtocols: []string{"postgresql"}}), http.StatusNoContent, "")
	expect(t, ssh.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true}), http.StatusNoContent, "")
	rec = ssh.post("/rotations/claim", all)
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Rotation == nil || g.Rotation.Method != inventory.RotationWindows {
		t.Fatalf("windows claim: %+v", g)
	}
}

type httpResult struct {
	code int
	body string
}
