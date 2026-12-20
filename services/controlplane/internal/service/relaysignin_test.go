// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestRelaySignIn covers SSH sign-in through an access relay (ADR-0043):
// only an external member of the relay's organization comes in, with a
// second factor; anyone else is answered like a wrong password. The
// session is marked with the relay: it serves only connections through it,
// to the relay's organization, never the console; and a relay disabled
// since sign-in refuses the next connection.
func TestRelaySignIn(t *testing.T) {
	a := newTestAPI(t)
	a.remoteGateways()
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	a.user(acme.ID, "dave", "")
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	for _, u := range []uuid.UUID{bob.ID, root.ID} {
		if err := a.iam.AddMember(ctx, acme.ID, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.iam.AddMember(ctx, beta.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	for _, u := range []uuid.UUID{bob.ID, carol.ID, root.ID} {
		if _, err := a.iam.SetMemberExternal(ctx, acme.ID, u, true); err != nil {
			t.Fatal(err)
		}
	}
	alice, zed := a.login("alice"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	target := func(admin *session, org uuid.UUID, name string) {
		t.Helper()
		p := "/api/v1/orgs/" + org.String()
		rec := admin.do(http.MethodPost, p+"/assets", `{"name":"`+name+`","address":"192.0.2.5","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
		expect(t, rec, http.StatusCreated, "")
		asset := decodeID(t, rec.Body.String())
		rec = admin.do(http.MethodPost, p+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		if _, err := inv.SetSecret(ctx, v, org, decodeID(t, rec.Body.String()), inventory.Secret{Password: "s3cret"}); err != nil {
			t.Fatal(err)
		}
		expect(t, admin.do(http.MethodPost, p+"/access-policies",
			`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
			http.StatusCreated, "")
	}
	target(alice, acme.ID, "web-01")
	target(zed, beta.ID, "db-01")
	// app-02 is allowed from the office's addresses only; a deny from
	// elsewhere waits, disabled.
	pa := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, pa+"/assets", `{"name":"app-02","address":"192.0.2.6","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	appAsset := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, pa+"/assets/"+appAsset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	rec = alice.do(http.MethodPost, pa+"/access-policies",
		`{"name":"allow-app","effect":"allow","protocols":["ssh"],"source_cidrs":["198.51.100.0/24"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+appAsset.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	appAllow := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, pa+"/access-policies",
		`{"name":"deny-app","effect":"deny","status":"disabled","protocols":["ssh"],"source_cidrs":["203.0.113.0/24"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+appAsset.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	appDeny := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/relays", `{"name":"paris","address":"relay.example.com:7443","host_key":"SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"}`)
	expect(t, rec, http.StatusCreated, "")
	relay := decodeID(t, rec.Body.String())

	// Second factors on; bob, dave (inside) and root set up an
	// authenticator, carol does not.
	withMFA(a)
	enrol := func(s *session) string {
		t.Helper()
		rec := s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
		expect(t, rec, http.StatusCreated, "")
		secret := decode[struct {
			Secret string `json:"secret"`
		}](t, rec).Secret
		expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`), http.StatusOK, "")
		return secret
	}
	b := a.login("bob")
	secret := enrol(b)
	enrol(a.login("dave"))
	enrol(a.loginState(t, "root", "enroll"))

	conns := connect.New(a.db, inv)
	conns.Vault = v
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, MFA: a.srv.MFA, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	login := func(name, through string) *httptest.ResponseRecorder {
		return gw.post("/login", gatewayapi.LoginRequest{Username: name, Password: "password of " + name, ClientAddress: "198.51.100.7", RelayID: through})
	}

	// Through no active relay, the password is not even checked.
	expect(t, login("bob", uuid.NewString()), http.StatusForbidden, "RELAY_REFUSED")
	expect(t, login("bob", "not-an-id"), http.StatusForbidden, "RELAY_REFUSED")
	// An inside account (even with a second factor), an external member
	// without a second factor and an installation administrator (even
	// external in the organization, with a second factor) are answered like
	// a wrong password.
	for _, name := range []string{"alice", "dave", "root", "zed"} {
		expect(t, login(name, relay.String()), http.StatusUnauthorized, "INVALID_CREDENTIALS")
	}
	// carol, an external member without a second factor, sets one up in
	// the console through the portal first (ADR-0043, amended
	// 2026-12-19); she never signs in from inside.
	expect(t, login("carol", relay.String()), http.StatusForbidden, "MFA_ENROLL_REQUIRED")
	expect(t, login("carol", ""), http.StatusUnauthorized, "INVALID_CREDENTIALS")
	// bob comes in, with his code.
	rec = login("bob", relay.String())
	expect(t, rec, http.StatusOK, "")
	if s := decode[gatewayapi.SessionResponse](t, rec); s.MFAState != "verify" {
		t.Fatalf("state: %+v", s)
	}
	rec = gw.post("/mfa", gatewayapi.CodeRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session, Code: step(t, secret, 1), ClientAddress: "198.51.100.7"})
	expect(t, rec, http.StatusOK, "")
	outside := decode[gatewayapi.SessionResponse](t, rec).Session
	connectAs := func(session, through, asset, org string) *httptest.ResponseRecorder {
		return gw.post("/connections", gatewayapi.ConnectionRequest{Session: session, Account: "root", Asset: asset, Org: org, Protocol: "ssh",
			ClientAddress: "198.51.100.7", EnforcesActions: true, RelayID: through})
	}

	// The session serves connections through its relay only, to the
	// relay's organization only.
	expect(t, connectAs(outside, "", "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, connectAs(outside, uuid.NewString(), "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, connectAs(outside, relay.String(), "db-01", "beta"), http.StatusNotFound, "TARGET_NOT_FOUND")
	expect(t, connectAs(outside, relay.String(), "db-01", ""), http.StatusNotFound, "TARGET_NOT_FOUND")
	rec = connectAs(outside, relay.String(), "web-01", "")
	expect(t, rec, http.StatusOK, "")
	grant := decode[gatewayapi.Grant](t, rec)
	var marked *uuid.UUID
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT relay_id FROM connections WHERE org_id = $1 AND id = $2", acme.ID, grant.ID).Scan(&marked)
	}); err != nil {
		t.Fatal(err)
	}
	if marked == nil || *marked != relay {
		t.Fatalf("connection not marked: %v", marked)
	}

	// The address a relay reports is not believed by a policy's source
	// addresses: an allow limited to it does not hold, a deny limited to
	// other addresses does.
	policies := access.New(a.db)
	app := func(effect, status string, cidrs ...string) access.Input {
		return access.Input{Name: effect + "-app", Effect: effect, Status: status, Users: []uuid.UUID{bob.ID},
			Assets: []uuid.UUID{appAsset}, Protocols: []string{"ssh"}, SourceCIDRs: cidrs}
	}
	expect(t, connectAs(outside, relay.String(), "app-02", ""), http.StatusForbidden, "ACCESS_DENIED")
	if _, err := policies.Replace(ctx, acme.ID, appAllow, app(access.EffectAllow, access.StatusActive)); err != nil {
		t.Fatal(err)
	}
	if _, err := policies.Replace(ctx, acme.ID, appDeny, app(access.EffectDeny, access.StatusActive, "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	expect(t, connectAs(outside, relay.String(), "app-02", ""), http.StatusForbidden, "ACCESS_DENIED")
	if err := policies.Delete(ctx, acme.ID, appDeny); err != nil {
		t.Fatal(err)
	}
	expect(t, connectAs(outside, relay.String(), "app-02", ""), http.StatusOK, "")

	// Never the console.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: b.cookie.Name, Value: outside})
	console := httptest.NewRecorder()
	a.mux.ServeHTTP(console, req)
	expect(t, console, http.StatusUnauthorized, "")

	// An inside session is refused through a relay (erin, from inside,
	// needs no second factor while only administrators must have one).
	a.auth.SetRequireUserMFA(false)
	a.user(acme.ID, "erin", "")
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "erin", Password: "password of erin", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	inside := decode[gatewayapi.SessionResponse](t, rec).Session
	expect(t, connectAs(inside, relay.String(), "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, connectAs(inside, "", "web-01", ""), http.StatusForbidden, "ACCESS_DENIED")

	// Marked internal, or the relay disabled, the next connection is
	// refused.
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	expect(t, connectAs(outside, relay.String(), "web-01", ""), http.StatusForbidden, "RELAY_REFUSED")
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	expect(t, connectAs(outside, relay.String(), "web-01", ""), http.StatusOK, "")
	disabled := "disabled"
	if _, err := inv.UpdateRelay(ctx, acme.ID, relay, inventory.RelayUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	expect(t, connectAs(outside, relay.String(), "web-01", ""), http.StatusForbidden, "RELAY_REFUSED")
	expect(t, login("bob", relay.String()), http.StatusForbidden, "RELAY_REFUSED")

	// The session logs out at the gateway.
	expect(t, gw.post("/logout", gatewayapi.LogoutRequest{Session: outside}), http.StatusNoContent, "")
	expect(t, connectAs(outside, relay.String(), "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")

	// A freeze of panic mode (ADR-0046) shuts them out from outside too.
	active := "active"
	if _, err := inv.UpdateRelay(ctx, acme.ID, relay, inventory.RelayUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	expect(t, login("bob", relay.String()), http.StatusOK, "")
	if _, err := panicmode.New(a.db).FreezeOrg(ctx, acme.ID, panicmode.Target{Scope: panicmode.ScopeUser, User: bob.ID}, "test",
		panicmode.Actor{Username: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, login("bob", relay.String()), http.StatusUnauthorized, "INVALID_CREDENTIALS")
}
