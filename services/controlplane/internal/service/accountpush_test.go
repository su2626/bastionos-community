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
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

// TestAccountPush covers account push (ADR-0086): a secret set through a
// privileged account of the asset, for an account that may have none,
// decided for the privileged account, and handed only to a gateway that
// pushes.
func TestAccountPush(t *testing.T) {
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
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: discard, Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}

	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	account := func(body string) uuid.UUID {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", body)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	ops := account(`{"username":"ops","credential_type":"password","privileged":true}`)
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+ops.String()+"/secret", `{"password":"ops password"}`), http.StatusNoContent, "")
	plain := account(`{"username":"web","credential_type":"password"}`)
	expect(t, aliceS.do(http.MethodPut, base+"/accounts/"+plain.String()+"/secret", `{"password":"web password"}`), http.StatusNoContent, "")
	app := account(`{"username":"app","credential_type":"password"}`)
	// Alice may connect to ops and web, not app: a push's decision is made
	// for the account it goes through.
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+alice.ID.String()+`"]},"targets":{"accounts":["`+ops.String()+`","`+plain.String()+`"]}}`),
		http.StatusCreated, "")
	rotations := base + "/accounts/" + app.String() + "/rotations"
	push := func(body string) string {
		t.Helper()
		rec := aliceS.do(http.MethodPost, rotations, body)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	latest := func() (r struct {
		rotationJSON
		Via    *uuid.UUID `json:"via_account_id"`
		Create *bool      `json:"create_account"`
	}) {
		t.Helper()
		rec := aliceS.do(http.MethodGet, rotations, "")
		expect(t, rec, http.StatusOK, "")
		items := decode[struct {
			Items []json.RawMessage `json:"items"`
		}](t, rec).Items
		if err := json.Unmarshal(items[0], &r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	// Without a license that entitles Secrets Autopilot, no push.
	a.srv.License = licensing.New(a.db)
	expect(t, aliceS.do(http.MethodPost, rotations, `{"via_account_id":"`+ops.String()+`"}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)

	// Without a push, the decision is for app, which alice may not
	// connect to. Through itself, through a plain account, or created
	// without a push: refused.
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, aliceS.do(http.MethodPost, rotations, `{"via_account_id":"`+app.String()+`"}`), http.StatusBadRequest, "")
	expect(t, aliceS.do(http.MethodPost, rotations, `{"create_account":true}`), http.StatusBadRequest, "")
	expect(t, aliceS.do(http.MethodPost, rotations, `{"via_account_id":"`+plain.String()+`"}`), http.StatusConflict, "PUSH_VIA_INVALID")

	// A gateway that does not push is refused it: it would change ops's
	// own password. Nothing ran.
	t1 := push(`{"via_account_id":"` + ops.String() + `","create_account":true}`)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t1, EnforcesActions: true, Modes: true, Exec: true, Rotations: true,
		KeyRotations: true}), http.StatusConflict, "GATEWAY_OUTDATED")
	if r := latest(); r.Status != inventory.RotationFailed || r.Reason != "gateway_outdated" || r.Via == nil || *r.Via != ops ||
		r.Create == nil || !*r.Create {
		t.Fatalf("refused: %+v", r)
	}

	// One that pushes signs in as ops and sets app's password.
	t2 := push(`{"via_account_id":"` + ops.String() + `","create_account":true}`)
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: t2, EnforcesActions: true, Modes: true, Exec: true, Rotations: true,
		KeyRotations: true, AccountPush: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	opsPath := "orgs/" + acme.ID.String() + "/accounts/" + ops.String()
	appPath := "orgs/" + acme.ID.String() + "/accounts/" + app.String()
	if g.Username != "ops" || g.AccountID != ops || g.Credential.Path != opsPath || g.Rotation == nil || g.Rotation.Push == nil ||
		g.Rotation.NewPassword.Path != appPath || *g.Rotation.Push != (gatewayapi.PushAccount{AccountID: app, Username: "app",
		CredentialType: inventory.CredentialPassword, Create: true}) {
		t.Fatalf("grant: %+v (rotation %+v)", g, g.Rotation)
	}
	expect(t, gw.post("/connections/"+g.ID.String()+"/rotation", gatewayapi.RotationRequest{OrgID: acme.ID, Outcome: connect.RotationSucceeded}),
		http.StatusNoContent, "")
	if r := latest(); r.Status != inventory.RotationSucceeded {
		t.Fatalf("succeeded: %+v", r)
	}
	acct, err := inv.GetAccount(ctx, acme.ID, app)
	if err != nil {
		t.Fatal(err)
	}
	if !acct.HasSecret {
		t.Fatal("app has no secret after the push")
	}
	// app has a secret now: a plain rotation is decided for app itself,
	// which alice may not connect to.
	expect(t, aliceS.do(http.MethodPost, rotations, `{}`), http.StatusForbidden, "ACCESS_DENIED")

	// A module's push waits for a gateway that pushes.
	lic := testLicense(t, a, "pro-active", alice.ID)
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: entitlements{lic}, Log: discard, Rotations: conns, Authz: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}
	ask, _ := json.Marshal(moduleapi.RotationCreate{Account: app, User: alice.ID, Reference: "push-1", Via: ops})
	rec = sa.do(http.MethodPost, "/rotations", string(ask))
	expect(t, rec, http.StatusCreated, "")
	r := decode[moduleapi.Rotation](t, rec)
	expect(t, gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true}), http.StatusNoContent, "")
	rec = gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true, AccountPush: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Rotation == nil || g.Rotation.ID != r.ID || g.Username != "ops" || g.Rotation.Push == nil ||
		g.Rotation.Push.Username != "app" || g.Rotation.Push.Create {
		t.Fatalf("claimed: %+v", g)
	}
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: app, User: alice.ID, Reference: "push-2", Create: true})
	expect(t, sa.do(http.MethodPost, "/rotations", string(ask)), http.StatusBadRequest, "")

	// A first push to svc, queued: svc's credential type cannot change
	// meanwhile (the secret written is of the current type).
	svc := account(`{"username":"svc","credential_type":"password"}`)
	ask, _ = json.Marshal(moduleapi.RotationCreate{Account: svc, User: alice.ID, Reference: "push-3", Via: ops})
	rec = sa.do(http.MethodPost, "/rotations", string(ask))
	expect(t, rec, http.StatusCreated, "")
	queued := decode[moduleapi.Rotation](t, rec)
	expect(t, aliceS.do(http.MethodPatch, base+"/accounts/"+svc.String(), `{"credential_type":"ssh_key"}`), http.StatusConflict, "ROTATION_IN_PROGRESS")
	// ops is no longer privileged when a gateway claims it: checked again,
	// the push fails and nothing is handed out.
	expect(t, aliceS.do(http.MethodPatch, base+"/accounts/"+ops.String(), `{"privileged":false}`), http.StatusOK, "")
	expect(t, gw.post("/rotations/claim", gatewayapi.RotationClaimRequest{EnforcesActions: true, KeyRotations: true, AccountPush: true}),
		http.StatusNoContent, "")
	rec = sa.do(http.MethodGet, "/rotations/"+queued.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	if r := decode[moduleapi.Rotation](t, rec); r.Status != inventory.RotationFailed || r.Reason != connect.RotationPushInvalid {
		t.Fatalf("revalidated: %+v", r)
	}
	// With it ended, the type can change.
	expect(t, aliceS.do(http.MethodPatch, base+"/accounts/"+svc.String(), `{"credential_type":"ssh_key"}`), http.StatusOK, "")
}
