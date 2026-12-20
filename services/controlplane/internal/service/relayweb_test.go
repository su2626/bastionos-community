// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/relaylink"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestRelayWebAccess covers the console through an access relay
// (ADR-0043): only an external member of the relay's organization signs
// in, with a second factor; the session works only through that relay, on
// a short list of operations, in the relay's organization; its terminal
// tickets open only through that relay.
func TestRelayWebAccess(t *testing.T) {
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
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	if err := a.iam.AddMember(ctx, acme.ID, root.ID); err != nil {
		t.Fatal(err)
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
		rec := admin.do(http.MethodPost, p+"/assets", `{"name":"`+name+`","address":"192.0.2.5","platform":"macos","protocols":[{"name":"ssh","port":22},{"name":"vnc","port":5900}]}`)
		expect(t, rec, http.StatusCreated, "")
		asset := decodeID(t, rec.Body.String())
		rec = admin.do(http.MethodPost, p+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		if _, err := inv.SetSecret(ctx, v, org, decodeID(t, rec.Body.String()), inventory.Secret{Password: "s3cret"}); err != nil {
			t.Fatal(err)
		}
		expect(t, admin.do(http.MethodPost, p+"/access-policies",
			`{"name":"ops","effect":"allow","protocols":["ssh","vnc"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
			http.StatusCreated, "")
	}
	target(alice, acme.ID, "web-01")
	target(zed, beta.ID, "db-01")
	relayOf := func(name, address string) uuid.UUID {
		rec := alice.do(http.MethodPost, base+"/relays", `{"name":"`+name+`","address":"`+address+`","host_key":"`+testRelayKey(name)+`"}`)
		expect(t, rec, http.StatusCreated, "")
		return decodeID(t, rec.Body.String())
	}
	paris, lyon := relayOf("paris", "relay.example.com:7443"), relayOf("lyon", "relay2.example.com:7443")

	withMFA(a)
	b := a.login("bob")
	rec := b.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = b.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	b.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	expect(t, b.do(http.MethodGet, base+"/my-targets", ""), http.StatusOK, "")

	// through sends a request as the relay entry does.
	through := func(relay string, s *session, method, path, body string) *httptest.ResponseRecorder {
		return a.do(s, method, path, body, map[string]string{relaylink.EntryHeader: relay})
	}
	signIn := func(relay, name string) *httptest.ResponseRecorder {
		return through(relay, nil, http.MethodPost, "/api/v1/auth/login", `{"username":"`+name+`","password":"password of `+name+`"}`)
	}

	// Through no active relay, nothing is answered.
	expect(t, signIn(uuid.NewString(), "bob"), http.StatusForbidden, "RELAY_REFUSED")
	expect(t, signIn("unknown", "bob"), http.StatusForbidden, "RELAY_REFUSED")
	// An inside account and an installation administrator are answered
	// like a wrong password.
	for _, name := range []string{"alice", "root"} {
		expect(t, signIn(paris.String(), name), http.StatusUnauthorized, "INVALID_CREDENTIALS")
	}
	// carol, external in acme only, has a portal: she comes in through it
	// only (ADR-0043, amended 2026-12-19), and sets up her authenticator
	// app there.
	expect(t, a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"carol","password":"password of carol"}`, nil),
		http.StatusUnauthorized, "INVALID_CREDENTIALS")
	rec = signIn(paris.String(), "carol")
	expect(t, rec, http.StatusOK, "")
	if got := decode[sessionBody](t, rec).MFAState; got != "enroll" {
		t.Fatalf("carol's mfa state %q, want enroll", got)
	}
	c := &session{a: a, cookie: rec.Result().Cookies()[0], csrf: decode[sessionBody](t, rec).CSRF}
	expect(t, through(paris.String(), c, http.MethodGet, base+"/my-targets", ""), http.StatusForbidden, "MFA_REQUIRED")
	rec = through(paris.String(), c, http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	carolSecret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = through(paris.String(), c, http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, carolSecret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	c.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	expect(t, through(paris.String(), c, http.MethodGet, base+"/my-targets", ""), http.StatusOK, "")
	// Her session never serves from inside, and an inside session of
	// hers ends once her organization has a portal.
	expect(t, c.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	// No single sign-on from outside yet.
	if body := through(paris.String(), nil, http.MethodGet, "/api/v1/auth/sso/providers", "").Body.String(); body != `{"items":[]}`+"\n" {
		t.Fatalf("providers: %q", body)
	}

	// bob signs in, with his code.
	rec = signIn(paris.String(), "bob")
	expect(t, rec, http.StatusOK, "")
	if got := decode[sessionBody](t, rec).MFAState; got != "verify" {
		t.Fatalf("mfa state %q", got)
	}
	outside := &session{a: a, cookie: rec.Result().Cookies()[0], csrf: decode[sessionBody](t, rec).CSRF}
	expect(t, through(paris.String(), outside, http.MethodGet, base+"/my-targets", ""), http.StatusForbidden, "MFA_REQUIRED")
	// Were bob an administrator made to use a security key (ADR-0062),
	// his code would be refused here, where no key can answer, and not
	// used up.
	admin := a.auth.Admin
	a.auth.Admin = func(context.Context, uuid.UUID) (bool, error) { return true, nil }
	a.auth.SetRequireAdminKeys(true)
	expect(t, through(paris.String(), outside, http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, secret, 1)+`"}`),
		http.StatusForbidden, "SECURITY_KEY_REQUIRED")
	a.auth.Admin = admin
	a.auth.SetRequireAdminKeys(false)
	rec = through(paris.String(), outside, http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, secret, 1)+`"}`)
	expect(t, rec, http.StatusOK, "")
	outside.rotate(t, rec, decode[sessionBody](t, rec).CSRF)

	// The session sees the relay's organization only.
	rec = through(paris.String(), outside, http.MethodGet, "/api/v1/auth/session", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, acme.ID.String()) || strings.Contains(body, beta.ID.String()) {
		t.Fatalf("session: %s", body)
	}
	rec = through(paris.String(), outside, http.MethodGet, "/api/v1/orgs", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, acme.ID.String()) || strings.Contains(body, beta.ID.String()) {
		t.Fatalf("orgs: %s", body)
	}
	rec = through(paris.String(), outside, http.MethodGet, base+"/my-targets", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), "web-01") {
		t.Fatalf("targets: %s", rec.Body)
	}
	expect(t, through(paris.String(), outside, http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/my-targets", ""), http.StatusNotFound, "")
	// All my access, through a relay: only what the web terminal opens.
	rec = through(paris.String(), outside, http.MethodGet, base+"/my-access", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, "web-01") || !strings.Contains(body, `"ssh"`) || strings.Contains(body, `"vnc"`) {
		t.Fatalf("my access through a relay: %s", body)
	}
	if body := b.do(http.MethodGet, base+"/my-access", "").Body.String(); !strings.Contains(body, `"vnc"`) {
		t.Fatalf("my access from inside: %s", body)
	}
	expect(t, through(paris.String(), outside, http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/terminal-tickets",
		`{"account":"root","asset":"db-01"}`), http.StatusNotFound, "")
	// Only the operations open through a relay.
	for _, path := range []string{base + "/assets", base + "/relays", base + "/connections", "/api/v1/system/license", "/api/v1/panic", base + "/database-tokens"} {
		expect(t, through(paris.String(), outside, http.MethodGet, path, ""), http.StatusForbidden, "RELAY_REFUSED")
	}
	expect(t, through(paris.String(), outside, http.MethodPost, base+"/adhoc-runs", `{}`), http.StatusForbidden, "RELAY_REFUSED")
	expect(t, through(paris.String(), outside, http.MethodPost, "/api/v1/me/mfa/totp/disable", `{}`), http.StatusForbidden, "RELAY_REFUSED")

	// Never inside, nor through another relay; an inside session is not
	// accepted through a relay.
	expect(t, outside.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, through(lyon.String(), outside, http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, through(paris.String(), b, http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, through(paris.String(), alice, http.MethodGet, base+"/my-targets", ""), http.StatusUnauthorized, "UNAUTHENTICATED")

	// A terminal ticket opens only through the relay of its session.
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Authz: a.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	ticket := func(s *session, relay string) string {
		t.Helper()
		var rec *httptest.ResponseRecorder
		if relay == "" {
			rec = s.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
		} else {
			rec = through(relay, s, http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
		}
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	redeem := func(ticket, relay string) *httptest.ResponseRecorder {
		return gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket, EnforcesActions: true, Modes: true, Exec: true, RelayID: relay})
	}
	expect(t, redeem(ticket(outside, paris.String()), ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, redeem(ticket(outside, paris.String()), lyon.String()), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, redeem(ticket(b, ""), paris.String()), http.StatusUnauthorized, "UNAUTHENTICATED")
	rec = redeem(ticket(outside, paris.String()), paris.String())
	expect(t, rec, http.StatusOK, "")
	grant := decode[gatewayapi.Grant](t, rec)
	var marked *uuid.UUID
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), "SELECT relay_id FROM connections WHERE org_id = $1 AND id = $2", acme.ID, grant.ID).Scan(&marked)
	}); err != nil {
		t.Fatal(err)
	}
	if marked == nil || *marked != paris {
		t.Fatalf("connection not marked: %v", marked)
	}
	// From inside, the same user's tickets still work.
	expect(t, redeem(ticket(b, ""), ""), http.StatusOK, "")
	expect(t, through(paris.String(), outside, http.MethodGet, base+"/my-connections", ""), http.StatusOK, "")

	// Marked internal, the session no longer works; marked external again,
	// it does.
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	expect(t, through(paris.String(), outside, http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	expect(t, through(paris.String(), outside, http.MethodGet, "/api/v1/auth/session", ""), http.StatusOK, "")
	// A freeze revokes the session (ADR-0046): a ticket asked before it
	// does not open after it, and bob does not sign in again.
	pending := ticket(outside, paris.String())
	if _, err := panicmode.New(a.db).FreezeOrg(ctx, acme.ID, panicmode.Target{Scope: panicmode.ScopeUser, User: bob.ID}, "test",
		panicmode.Actor{Username: "test"}, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, redeem(pending, paris.String()), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, through(paris.String(), outside, http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, signIn(paris.String(), "bob"), http.StatusUnauthorized, "INVALID_CREDENTIALS")
}

// testRelayKey is a relay key fingerprint of its own for each name (a key
// belongs to one relay of the installation).
func testRelayKey(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
