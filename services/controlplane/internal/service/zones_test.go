// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestZones covers zones and their jump hosts (ADR-0040): one hop only,
// the jump account's secret and address in the grant of a gateway that
// goes through jump hosts, refusal to one that does not, the jump host's
// own host key, and what cannot be deleted while it is used.
func TestZones(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	asset := func(body string) uuid.UUID {
		t.Helper()
		rec := alice.do(http.MethodPost, base+"/assets", body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	account := func(asset uuid.UUID, username string) uuid.UUID {
		t.Helper()
		rec := alice.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"`+username+`","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		if _, err := inv.SetSecret(ctx, v, acme.ID, id, inventory.Secret{Password: "password of " + username}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	jumpHost := asset(`{"name":"jump-01","address":"192.0.2.1","platform":"linux","protocols":[{"name":"ssh","port":2201}]}`)
	jump := account(jumpHost, "tunnel")
	rdp := asset(`{"name":"win-01","address":"192.0.2.2","platform":"windows","protocols":[{"name":"rdp","port":3389}]}`)
	admin := account(rdp, "admin")

	// A jump account must be on an asset reached with SSH.
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"dmz","jump_account_id":"`+admin.String()+`"}`), http.StatusBadRequest, "JUMP_INVALID")
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"dmz","jump_account_id":"`+uuid.NewString()+`"}`), http.StatusNotFound, "")
	rec := alice.do(http.MethodPost, base+"/zones", `{"name":"dmz","description":"behind the firewall","jump_account_id":"`+jump.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	zone := decodeID(t, rec.Body.String())
	if b := rec.Body.String(); !strings.Contains(b, `"jump_asset_name":"jump-01"`) || !strings.Contains(b, `"jump_username":"tunnel"`) {
		t.Fatalf("zone: %s", b)
	}
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"DMZ","jump_account_id":"`+jump.String()+`"}`), http.StatusConflict, "ZONE_NAME_TAKEN")

	web := asset(`{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}],"zone_id":"` + zone.String() + `"}`)
	root := account(web, "root")
	expect(t, alice.do(http.MethodGet, base+"/assets?zone_id="+zone.String(), ""), http.StatusOK, "")
	if b := alice.do(http.MethodGet, base+"/assets?zone_id="+zone.String(), "").Body.String(); !strings.Contains(b, "web-01") || strings.Contains(b, "jump-01") {
		t.Fatalf("assets of the zone: %s", b)
	}
	if b := alice.do(http.MethodGet, base+"/zones?q=dm", "").Body.String(); !strings.Contains(b, `"assets":1`) {
		t.Fatalf("zones: %s", b)
	}
	// One hop only: an asset of a zone is no jump host, and a jump host is
	// in no zone.
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"inner","jump_account_id":"`+root.String()+`"}`), http.StatusBadRequest, "JUMP_INVALID")
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+jumpHost.String(), `{"zone_id":"`+zone.String()+`"}`), http.StatusBadRequest, "JUMP_INVALID")
	expect(t, alice.do(http.MethodPatch, base+"/zones/"+zone.String(), `{"jump_account_id":"`+root.String()+`"}`), http.StatusBadRequest, "JUMP_INVALID")

	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	open := func(jumps bool) *gatewayapiResult {
		t.Helper()
		rec := gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
			ClientAddress: "192.0.2.10", EnforcesActions: true, Jumps: jumps})
		return &gatewayapiResult{rec.Code, rec.Body.String()}
	}

	// A gateway that does not go through jump hosts is refused.
	if r := open(false); r.code != http.StatusForbidden || !strings.Contains(r.body, "jump_unsupported") {
		t.Fatalf("without jumps: %d %s", r.code, r.body)
	}
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10", EnforcesActions: true, Jumps: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	j := g.Jump
	if j == nil || j.AccountID != jump || j.AssetID != jumpHost || j.Address != "192.0.2.1" || j.Port != 2201 || j.Username != "tunnel" ||
		j.Credential.Path != "orgs/"+acme.ID.String()+"/accounts/"+jump.String() || g.Address != "10.0.0.1" {
		t.Fatalf("grant: %+v jump %+v", g, j)
	}

	// The jump host's key is its own: trusted on first use, then checked.
	hostKey := func(id uuid.UUID, key string, jump bool) *gatewayapiResult {
		rec := gw.post("/connections/"+id.String()+"/host-key", gatewayapi.HostKeyRequest{OrgID: acme.ID, Key: key, Jump: jump})
		return &gatewayapiResult{rec.Code, rec.Body.String()}
	}
	if r := hostKey(g.ID, "ssh-ed25519 AAAAjump", true); r.code != http.StatusNoContent {
		t.Fatalf("jump key: %d %s", r.code, r.body)
	}
	if r := hostKey(g.ID, "ssh-ed25519 AAAAweb", false); r.code != http.StatusNoContent {
		t.Fatalf("target key: %d %s", r.code, r.body)
	}
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10", EnforcesActions: true, Jumps: true})
	expect(t, rec, http.StatusOK, "")
	g2 := decode[gatewayapi.Grant](t, rec)
	if g2.Jump == nil || g2.Jump.HostKey != "ssh-ed25519 AAAAjump" || g2.HostKey != "ssh-ed25519 AAAAweb" {
		t.Fatalf("trusted keys: %+v %+v", g2, g2.Jump)
	}
	if r := hostKey(g2.ID, "ssh-ed25519 AAAAother", true); r.code != http.StatusConflict || !strings.Contains(r.body, "HOST_KEY_MISMATCH") {
		t.Fatalf("jump mismatch: %d %s", r.code, r.body)
	}
	if c, err := conns.Get(ctx, acme.ID, g2.ID); err != nil || c.Status != connect.StatusFailed || c.Reason != connect.ReasonJumpHostKeyMismatch {
		t.Fatalf("after a mismatch: %+v %v", c, err)
	}

	// What a zone uses cannot be deleted.
	expect(t, alice.do(http.MethodDelete, base+"/zones/"+zone.String(), ""), http.StatusConflict, "ZONE_NOT_EMPTY")
	if err := inv.DeleteAccount(ctx, v, acme.ID, jump); !errors.Is(err, inventory.ErrInUse) {
		t.Fatalf("delete the jump account: %v", err)
	}

	// A disabled jump account refuses the connection.
	expect(t, alice.do(http.MethodPatch, base+"/accounts/"+jump.String(), `{"status":"disabled"}`), http.StatusOK, "")
	if r := open(true); r.code != http.StatusForbidden || !strings.Contains(r.body, "jump_unavailable") {
		t.Fatalf("disabled jump: %d %s", r.code, r.body)
	}
	expect(t, alice.do(http.MethodPatch, base+"/accounts/"+jump.String(), `{"status":"active"}`), http.StatusOK, "")

	// Out of the zone, the asset is reached directly; the empty zone can
	// then be deleted.
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+web.String(), `{"zone_id":"00000000-0000-0000-0000-000000000000"}`), http.StatusOK, "")
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10", EnforcesActions: true})
	expect(t, rec, http.StatusOK, "")
	if decode[gatewayapi.Grant](t, rec).Jump != nil {
		t.Fatal("jump out of the zone")
	}
	expect(t, alice.do(http.MethodDelete, base+"/zones/"+zone.String(), ""), http.StatusNoContent, "")

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var created, jumped, trusted bool
	for _, r := range recs {
		e := string(r.Envelope)
		created = created || strings.Contains(e, `"resource":"zone"`) && strings.Contains(e, `"action":"create"`)
		jumped = jumped || strings.Contains(e, connect.AccessDecision) && strings.Contains(e, `"jump_account_id":"`+jump.String()+`"`)
		trusted = trusted || strings.Contains(e, `"as_jump_host":true`)
	}
	if !created || !jumped || !trusted {
		t.Fatalf("audit: zone created %v, decision with the jump %v, jump key trusted %v", created, jumped, trusted)
	}
}

type gatewayapiResult struct {
	code int
	body string
}
