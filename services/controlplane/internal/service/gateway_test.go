// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
)

// wrappingVault is recordingVault that also wraps (EP-SEC-03).
type wrappingVault struct {
	recordingVault
	down bool
}

func (v *wrappingVault) Wrap(_ context.Context, path string, version int) (openbao.WrappedSecret, error) {
	if v.down {
		return openbao.WrappedSecret{}, context.DeadlineExceeded
	}
	return openbao.WrappedSecret{Token: "s.wrapped-" + path, Path: path, Version: version, Expires: time.Now().Add(time.Minute)}, nil
}

const sshGateway = "spiffe://bastionos/gateway/ssh/gw-0"

// gatewayClient calls the gateway API as peer.
type gatewayClient struct {
	t   *testing.T
	mux *http.ServeMux
	// instance and peer name the replica (ADR-0038), when set.
	instance, peer string
}

func (g *gatewayClient) post(path string, body any) *httptest.ResponseRecorder {
	g.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		g.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, gatewayapi.Prefix+path, strings.NewReader(string(b)))
	if g.instance != "" {
		req.Header.Set(gatewayapi.HeaderInstance, g.instance)
	}
	if g.peer != "" {
		req.Header.Set(gatewayapi.HeaderPeer, g.peer)
	}
	rec := httptest.NewRecorder()
	g.mux.ServeHTTP(rec, req)
	return rec
}

func TestGatewayConnections(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	withMFA(a)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	if err := a.iam.AddMember(ctx, beta.ID, carol.ID); err != nil {
		t.Fatal(err)
	}

	// Alice is an administrator: she sets up her app first (web console).
	alice := a.loginState(t, "alice", "enroll")
	rec := alice.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct{ Secret string }](t, rec).Secret
	rec = alice.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	alice.rotate(t, rec, decode[struct {
		Session struct {
			CSRF string `json:"csrf_token"`
		} `json:"session"`
	}](t, rec).Session.CSRF)

	base := "/api/v1/orgs/" + acme.ID.String()
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":2201}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"deploy","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	// deploy has no secret.
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`","`+carol.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	mux := http.NewServeMux()
	peer := sshGateway
	(&gatewayapi.Handler{Auth: a.auth, MFA: a.srv.MFA, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	const from = "192.0.2.10"
	login := func(name string) gatewayapi.SessionResponse {
		t.Helper()
		rec := gw.post("/login", gatewayapi.LoginRequest{Username: name, Password: "password of " + name, ClientAddress: from})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.SessionResponse](t, rec)
	}
	ask := func(session, account, asset, org string) *httptest.ResponseRecorder {
		return gw.post("/connections", gatewayapi.ConnectionRequest{Session: session, Account: account, Asset: asset, Org: org,
			Protocol: "ssh", ClientAddress: from})
	}

	// Only the SSH gateway may call.
	peer = "spiffe://bastionos/gateway/db/gw-0"
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: from}), http.StatusForbidden, "FORBIDDEN")
	peer = ""
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: from}), http.StatusForbidden, "FORBIDDEN")
	peer = sshGateway

	// Wrong password: the same answer and lockout as the console.
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "nope", ClientAddress: from}), http.StatusUnauthorized, "INVALID_CREDENTIALS")

	// Bob has no second factor: he must set up an app in the console first
	// (ADR-0089).
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: from}),
		http.StatusForbidden, "MFA_ENROLL_REQUIRED")

	// While only administrators must have one (BASTION_MFA_REQUIRE_USERS=
	// false), Bob signs in without. Allowed on web-01 (case of the name
	// ignored).
	a.auth.SetRequireUserMFA(false)
	bobS := login("bob")
	if bobS.MFAState != "complete" || bobS.Username != "bob" {
		t.Fatalf("bob: %+v", bobS)
	}
	rec = ask(bobS.Session, "root", "WEB-01", "")
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Address != "10.0.0.1" || g.Port != 2201 || g.Username != "root" || g.CredentialType != "password" ||
		g.Credential.Path != inventory.SecretPath(acme.ID, root) || g.Credential.Version != 1 || g.Credential.Token == "" ||
		g.OrgID != acme.ID || g.AssetID != web01 || g.HostKey != "" || time.Until(g.ExpiresAt) < 7*time.Hour ||
		strings.Join(g.Actions, ",") != "connect" || g.CredentialTemplate != nil {
		t.Fatalf("grant: %+v", g)
	}
	if strings.Contains(rec.Body.String(), "target password") {
		t.Fatal("grant holds the secret")
	}
	// An account without a secret, a missing target, another gateway.
	expect(t, ask(bobS.Session, "deploy", "web-01", ""), http.StatusConflict, "NO_SECRET")
	// deploy then follows a reusable account: the grant names the template
	// whose shared secret it carries (ADR-0028).
	tpl, err := inv.CreateTemplate(ctx, acme.ID, inventory.TemplateCreate{Username: "deploy", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.SetTemplateSecret(ctx, v, acme.ID, tpl.ID, inventory.Secret{Password: "shared password"}); err != nil {
		t.Fatal(err)
	}
	if _, err := inv.ApplyTemplate(ctx, acme.ID, tpl.ID, []uuid.UUID{web01}, nil); err != nil {
		t.Fatal(err)
	}
	rec = ask(bobS.Session, "deploy", "web-01", "")
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Credential.Path != inventory.TemplateSecretPath(acme.ID, tpl.ID) ||
		g.CredentialTemplate == nil || *g.CredentialTemplate != tpl.ID {
		t.Fatalf("grant from a template: %+v", g)
	}
	expect(t, ask(bobS.Session, "root", "web-02", ""), http.StatusNotFound, "TARGET_NOT_FOUND")
	expect(t, ask(bobS.Session, "root", "web-01", "beta"), http.StatusNotFound, "TARGET_NOT_FOUND")
	expect(t, ask("bogus", "root", "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")

	// Host key: trusted on first use, then required.
	hk := func(id uuid.UUID, key string) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/host-key", gatewayapi.HostKeyRequest{OrgID: acme.ID, Key: key})
	}
	state := func(id uuid.UUID, op string, body gatewayapi.StateRequest) *httptest.ResponseRecorder {
		body.OrgID = acme.ID
		return gw.post("/connections/"+id.String()+"/"+op, body)
	}
	const key1, key2 = "ssh-ed25519 AAAAkey1", "ssh-ed25519 AAAAkey2"
	peer = "spiffe://bastionos/gateway/ssh/gw-1" // another instance does not own it
	expect(t, hk(g.ID, key1), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway
	expect(t, hk(g.ID, key1), http.StatusNoContent, "")
	expect(t, state(g.ID, "start", gatewayapi.StateRequest{}), http.StatusNoContent, "")
	expect(t, state(g.ID, "start", gatewayapi.StateRequest{}), http.StatusConflict, "CONNECTION_STATE")
	expect(t, state(g.ID, "end", gatewayapi.StateRequest{Reason: "Bad Reason"}), http.StatusConflict, "CONNECTION_STATE")
	expect(t, state(g.ID, "end", gatewayapi.StateRequest{Reason: "client_disconnected"}), http.StatusNoContent, "")
	expect(t, state(g.ID, "end", gatewayapi.StateRequest{}), http.StatusNoContent, "") // idempotent

	rec = ask(bobS.Session, "root", "web-01", "")
	expect(t, rec, http.StatusOK, "")
	g2 := decode[gatewayapi.Grant](t, rec)
	if g2.HostKey != key1 {
		t.Fatalf("known host key %q", g2.HostKey)
	}
	expect(t, hk(g2.ID, key2), http.StatusConflict, "HOST_KEY_MISMATCH")
	expect(t, state(g2.ID, "start", gatewayapi.StateRequest{}), http.StatusConflict, "CONNECTION_STATE")
	// After a reinstall, an administrator forgets the key: the next
	// connection trusts the one the host presents (ADR-0083).
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+web01.String(), `{"forget_ssh_host_key":true}`), http.StatusOK, "")
	rec = ask(bobS.Session, "root", "web-01", "")
	expect(t, rec, http.StatusOK, "")
	g3 := decode[gatewayapi.Grant](t, rec)
	if g3.HostKey != "" {
		t.Fatalf("forgotten host key %q", g3.HostKey)
	}
	expect(t, hk(g3.ID, key2), http.StatusNoContent, "")

	// The credential store down: refused, audited.
	v.down = true
	expect(t, ask(bobS.Session, "root", "web-01", ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	v.down = false

	// A transfers-only grant goes only to a gateway that enforces actions:
	// a gateway of the previous version would relay a shell anyway.
	erin := a.user(acme.ID, "erin", "")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"files only","effect":"allow","actions":["download"],"protocols":["ssh"],"subjects":{"users":["`+erin.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	erinS := login("erin")
	expect(t, ask(erinS.Session, "root", "web-01", ""), http.StatusConflict, "GATEWAY_OUTDATED")
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: erinS.Session, Account: "root", Asset: "web-01",
		Protocol: "ssh", ClientAddress: from, EnforcesActions: true})
	expect(t, rec, http.StatusOK, "")
	if got := strings.Join(decode[gatewayapi.Grant](t, rec).Actions, ","); got != "download" {
		t.Fatalf("transfers-only grant: %q", got)
	}

	// Logout ends the session for later requests.
	expect(t, gw.post("/logout", gatewayapi.LogoutRequest{Session: bobS.Session}), http.StatusNoContent, "")
	expect(t, ask(bobS.Session, "root", "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")

	// Carol is in acme and beta; beta has a web-01 with root too: she must
	// name the organization.
	bweb, err := inv.CreateAsset(ctx, beta.ID, inventory.AssetCreate{Name: "web-01", Address: "10.1.0.1", Platform: "linux",
		Protocols: []inventory.Protocol{{Name: "ssh", Port: 22}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.CreateAccount(ctx, beta.ID, bweb.ID, inventory.AccountCreate{Username: "root", CredentialType: inventory.CredentialPassword}); err != nil {
		t.Fatal(err)
	}
	// Bob is not in beta: naming it finds nothing there, even though beta
	// has that account (its inventory is not looked at).
	bobS = login("bob")
	expect(t, ask(bobS.Session, "root", "web-01", "beta"), http.StatusNotFound, "TARGET_NOT_FOUND")
	expect(t, ask(bobS.Session, "root", "web-01", "nosuchorg"), http.StatusNotFound, "TARGET_NOT_FOUND")

	carolS := login("carol")
	expect(t, ask(carolS.Session, "root", "web-01", ""), http.StatusConflict, "AMBIGUOUS_TARGET")
	expect(t, ask(carolS.Session, "root", "web-01", "acme"), http.StatusOK, "")
	rec = ask(carolS.Session, "root", "web-01", "beta")
	expect(t, rec, http.StatusForbidden, "ACCESS_DENIED")
	if !strings.Contains(rec.Body.String(), "no_matching_policy") {
		t.Fatalf("reason: %s", rec.Body)
	}

	// Alice has an app: password, then a code. A wrong code counts. She
	// is an administrator: made to use a security key in the console
	// (ADR-0062), she still signs in over SSH with her code, where no key
	// can answer.
	a.auth.SetRequireAdminKeys(true)
	defer a.auth.SetRequireAdminKeys(false)
	aliceS := login("alice")
	if aliceS.MFAState != "verify" {
		t.Fatalf("alice: %+v", aliceS)
	}
	expect(t, ask(aliceS.Session, "root", "web-01", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, gw.post("/mfa", gatewayapi.CodeRequest{Session: aliceS.Session, Code: "000000", ClientAddress: from}), http.StatusUnauthorized, "INVALID_CODE")
	code, err := totp.GenerateCode(secret, time.Now().Add(mfa.Period*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	rec = gw.post("/mfa", gatewayapi.CodeRequest{Session: aliceS.Session, Code: code, ClientAddress: from})
	expect(t, rec, http.StatusOK, "")
	full := decode[gatewayapi.SessionResponse](t, rec)
	if full.MFAState != "complete" || full.Session == aliceS.Session {
		t.Fatalf("after code: %+v", full)
	}
	// Fifteen wrong codes, whatever the addresses: the next one waits.
	for i := range 16 {
		status, code := http.StatusUnauthorized, "INVALID_CODE"
		if i == 15 {
			status, code = http.StatusTooManyRequests, "RATE_LIMITED"
		}
		expect(t, gw.post("/mfa", gatewayapi.CodeRequest{Session: login("alice").Session, Code: "000000",
			ClientAddress: fmt.Sprintf("198.51.100.%d", i+1)}), status, code)
	}
	a.auth.CodeAccepted(auth.Principal{User: iam.User{ID: full.UserID}})
	// Alice is not named by the policy: refused.
	expect(t, ask(full.Session, "root", "web-01", ""), http.StatusForbidden, "ACCESS_DENIED")
	// The same code in the console would only let her register a key.
	web := a.loginState(t, "alice", "verify")
	later := time.Now().UTC().Add(3 * mfa.Period * time.Second)
	a.srv.MFA.SetNow(func() time.Time { return later })
	code, err = totp.GenerateCode(secret, later)
	if err != nil {
		t.Fatal(err)
	}
	rec = web.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+code+`"}`)
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "enroll_key" {
		t.Fatalf("console session of alice: %s", rec.Body)
	}
	a.srv.MFA.SetNow(func() time.Time { return time.Now().UTC() })
	a.auth.SetRequireAdminKeys(false)

	// An administrator without an app cannot set one up over SSH.
	a.user(acme.ID, "dave", authz.RoleOrgAdmin)
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "dave", Password: "password of dave", ClientAddress: from}),
		http.StatusForbidden, "MFA_ENROLL_REQUIRED")

	// History and audit trail.
	var statuses []string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT status || ':' || reason FROM connections ORDER BY authorized_at")
		if err != nil {
			return err
		}
		statuses, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(statuses, ",") != "closed:client_disconnected,authorized:,failed:host_key_mismatch,authorized:,authorized:,authorized:" {
		t.Fatalf("connections: %v", statuses)
	}
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range recs {
		raw := string(r.Envelope)
		if strings.Contains(raw, "target password") || strings.Contains(raw, "shared password") || strings.Contains(raw, "s.wrapped") {
			t.Fatalf("audit holds a credential: %s", raw)
		}
		var env audit.Envelope
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		key := env.Schema + ":" + env.Outcome
		if env.Schema == audit.AdminChange {
			key += ":" + env.Data["action"].(string)
		}
		count[key]++
	}
	for k, want := range map[string]int{
		connect.AccessDecision + ":success":                 6, // bob four times (one from a template), erin, carol in acme
		connect.AccessDecision + ":failure":                 4, // no secret, store down, erin through an outdated gateway, alice
		connect.SessionStarted + ":success":                 1,
		connect.SessionEnded + ":success":                   1,
		connect.SessionEnded + ":failure":                   1, // host key mismatch
		audit.AdminChange + ":success:ssh_host_key.trusted": 2, // again once forgotten
		audit.AdminChange + ":success:update":               1, // forgotten
	} {
		if count[k] != want {
			t.Errorf("%s: %d events, want %d (all: %v)", k, count[k], want, count)
		}
	}
}
