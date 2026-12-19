// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

type createdToken struct {
	Secret string `json:"secret"`
	Token  struct {
		ID          uuid.UUID `json:"id"`
		Prefix      string    `json:"prefix"`
		Preset      string    `json:"preset"`
		Permissions []string  `json:"permissions"`
		Status      string    `json:"status"`
	} `json:"token"`
}

// newToken creates a token through the console session s.
func newToken(t *testing.T, s *session, body string) createdToken {
	t.Helper()
	rec := s.do(http.MethodPost, "/api/v1/me/api-tokens", body)
	expect(t, rec, http.StatusCreated, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("token answer may be cached")
	}
	var c createdToken
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Secret, "bos_") || !strings.HasPrefix(c.Secret, "bos_"+c.Token.Prefix) || c.Token.Status != "active" {
		t.Fatalf("created %s", rec.Body)
	}
	return c
}

// withToken calls the API as an automation would: the token, no cookie,
// no CSRF token.
func (a *testAPI) withToken(secret, method, path, body string) *http.Response {
	a.t.Helper()
	rec := a.do(nil, method, path, body, map[string]string{"Authorization": "Bearer " + secret})
	return rec.Result()
}

func expectStatus(t *testing.T, res *http.Response, status int, code string) {
	t.Helper()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if res.StatusCode != status {
		t.Fatalf("got %d, want %d: %s", res.StatusCode, status, b.String())
	}
	if code != "" && !strings.Contains(b.String(), `"code":"`+code+`"`) {
		t.Fatalf("want code %s: %s", code, b.String())
	}
}

func in(days int) string {
	return time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
}

func TestAPITokens(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	if err := a.iam.AddMember(ctx, beta.ID, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.authz.Bind(ctx, beta.ID, authz.RoleOrgAdmin, alice.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "bob", "")
	root, as, bs := a.login("root"), a.login("alice"), a.login("bob")
	acmeAssets := "/api/v1/orgs/" + acme.ID.String() + "/assets"
	betaAssets := "/api/v1/orgs/" + beta.ID.String() + "/assets"

	// The ready-made scopes.
	rec := bs.do(http.MethodGet, "/api/v1/api-token-presets", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"inventory_read"`) || !strings.Contains(rec.Body.String(), `"installation:users:write"`) {
		t.Errorf("presets %s", rec.Body)
	}

	// A read-only inventory token of an organization administrator reads
	// the inventory, without a CSRF token, and changes nothing.
	read := newToken(t, as, `{"name":"cmdb-read","preset":"inventory_read","expires_at":"`+in(30)+`"}`)
	expectStatus(t, a.withToken(read.Secret, http.MethodGet, acmeAssets, ""), http.StatusOK, "")
	expectStatus(t, a.withToken(read.Secret, http.MethodPost, acmeAssets, `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`),
		http.StatusForbidden, "FORBIDDEN")
	expectStatus(t, a.withToken(read.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String()+"/members", ""), http.StatusForbidden, "")

	// A full token holds all of its user's rights, no more.
	full := newToken(t, as, `{"name":"terraform","preset":"full","expires_at":"`+in(90)+`"}`)
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, acmeAssets, `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`),
		http.StatusCreated, "")
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, "/api/v1/orgs", `{"slug":"evil","display_name":"Evil"}`),
		http.StatusForbidden, "FORBIDDEN")

	// A token limited to one organization sees no other.
	only := newToken(t, as, `{"name":"acme-only","preset":"full","org_id":"`+acme.ID.String()+`","expires_at":"`+in(7)+`"}`)
	expectStatus(t, a.withToken(only.Secret, http.MethodGet, acmeAssets, ""), http.StatusOK, "")
	expectStatus(t, a.withToken(full.Secret, http.MethodGet, betaAssets, ""), http.StatusOK, "")
	expectStatus(t, a.withToken(only.Secret, http.MethodGet, betaAssets, ""), http.StatusNotFound, "")
	// Nor does it list the others, or its user's access there.
	listed := a.do(nil, http.MethodGet, "/api/v1/orgs", "", map[string]string{"Authorization": "Bearer " + only.Secret}).Body.String()
	if !strings.Contains(listed, acme.ID.String()) || strings.Contains(listed, beta.ID.String()) {
		t.Errorf("org-limited token lists %s", listed)
	}
	expectStatus(t, a.withToken(only.Secret, http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/my-access", ""), http.StatusNotFound, "")

	// A custom token: the chosen permissions only.
	custom := newToken(t, as, `{"name":"members","preset":"custom","permissions":["members:read"],"expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(custom.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String()+"/members", ""), http.StatusOK, "")
	expectStatus(t, a.withToken(custom.Secret, http.MethodGet, acmeAssets, ""), http.StatusForbidden, "")

	// What belongs to a browser session is closed to tokens, tokens
	// included.
	expectStatus(t, a.withToken(full.Secret, http.MethodGet, "/api/v1/me/api-tokens", ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, "/api/v1/me/api-tokens", `{"name":"x","preset":"full","expires_at":"`+in(1)+`"}`),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(full.Secret, http.MethodGet, "/api/v1/auth/session", ""), http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, "/api/v1/orgs/"+acme.ID.String()+"/terminal-tickets", `{}`),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	expectStatus(t, a.withToken(full.Secret, http.MethodPost, "/api/v1/orgs/"+acme.ID.String()+"/account-exports", `{"passphrase":"a long passphrase"}`),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")

	// The installation administrator's tokens: a second-factor reset
	// stays in the browser, and a token limited to the system
	// organization does not act on the installation.
	rootFull := newToken(t, root, `{"name":"ops","preset":"full","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(rootFull.Secret, http.MethodGet, "/api/v1/users", ""), http.StatusOK, "")
	expectStatus(t, a.withToken(rootFull.Secret, http.MethodDelete, "/api/v1/users/"+alice.ID.String()+"/mfa", ""),
		http.StatusForbidden, "BROWSER_SESSION_REQUIRED")
	sysOnly := newToken(t, root, `{"name":"sys","preset":"full","org_id":"`+store.SystemOrgID.String()+`","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(sysOnly.Secret, http.MethodGet, "/api/v1/users", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, root.do(http.MethodDelete, "/api/v1/api-tokens/"+rootFull.Token.ID.String(), ""), http.StatusNoContent, "")
	expect(t, root.do(http.MethodDelete, "/api/v1/api-tokens/"+sysOnly.Token.ID.String(), ""), http.StatusNoContent, "")

	// Bad tokens and bad requests.
	expectStatus(t, a.withToken("bos_"+strings.Repeat("A", 43), http.MethodGet, acmeAssets, ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expectStatus(t, a.withToken("nope", http.MethodGet, acmeAssets, ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	for _, body := range []string{
		`{"name":"x","preset":"nope","expires_at":"` + in(1) + `"}`,
		`{"name":"x","preset":"custom","permissions":["root:everything"],"expires_at":"` + in(1) + `"}`,
		`{"name":"x","preset":"custom","permissions":["secrets:export"],"expires_at":"` + in(1) + `"}`,
		`{"name":"x","preset":"custom","expires_at":"` + in(1) + `"}`,
		`{"name":"x","preset":"full","expires_at":"` + in(400) + `"}`,
		`{"name":"x","preset":"full","expires_at":"` + in(-1) + `"}`,
		`{"name":" x","preset":"full","expires_at":"` + in(1) + `"}`,
		`{"name":"x","preset":"full","org_id":"` + uuid.NewString() + `","expires_at":"` + in(1) + `"}`,
	} {
		expect(t, as.do(http.MethodPost, "/api/v1/me/api-tokens", body), http.StatusBadRequest, "")
	}
	// Bob's token may name only his organization.
	expect(t, bs.do(http.MethodPost, "/api/v1/me/api-tokens", `{"name":"x","preset":"full","org_id":"`+beta.ID.String()+`","expires_at":"`+in(1)+`"}`),
		http.StatusBadRequest, "")

	// Listing: one's own; all of them for the installation administrator.
	rec = as.do(http.MethodGet, "/api/v1/me/api-tokens", "")
	expect(t, rec, http.StatusOK, "")
	if n := strings.Count(rec.Body.String(), `"prefix"`); n != 4 || strings.Contains(rec.Body.String(), read.Secret) {
		t.Errorf("alice's tokens: %s", rec.Body)
	}
	expect(t, as.do(http.MethodGet, "/api/v1/api-tokens", ""), http.StatusForbidden, "FORBIDDEN")
	rec = root.do(http.MethodGet, "/api/v1/api-tokens", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"username":"alice"`) {
		t.Errorf("all tokens: %s", rec.Body)
	}

	// Revoking: one's own only; the administrator any.
	expect(t, bs.do(http.MethodDelete, "/api/v1/me/api-tokens/"+read.Token.ID.String(), ""), http.StatusNotFound, "")
	expect(t, as.do(http.MethodDelete, "/api/v1/me/api-tokens/"+read.Token.ID.String(), ""), http.StatusNoContent, "")
	expectStatus(t, a.withToken(read.Secret, http.MethodGet, acmeAssets, ""), http.StatusUnauthorized, "")
	expect(t, as.do(http.MethodDelete, "/api/v1/me/api-tokens/"+read.Token.ID.String(), ""), http.StatusNotFound, "")
	expect(t, as.do(http.MethodDelete, "/api/v1/api-tokens/"+only.Token.ID.String(), ""), http.StatusForbidden, "")
	expect(t, root.do(http.MethodDelete, "/api/v1/api-tokens/"+only.Token.ID.String(), ""), http.StatusNoContent, "")
	expectStatus(t, a.withToken(only.Secret, http.MethodGet, acmeAssets, ""), http.StatusUnauthorized, "")
	rec = as.do(http.MethodGet, "/api/v1/me/api-tokens", "")
	if strings.Count(rec.Body.String(), `"status":"revoked"`) != 2 {
		t.Errorf("revoked tokens not listed: %s", rec.Body)
	}

	// A disabled user's tokens stop; a new password ends them.
	if err := a.auth.SetPassword(ctx, alice, "another password of alice"); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(full.Secret, http.MethodGet, acmeAssets, ""), http.StatusUnauthorized, "")
	bobToken := newToken(t, bs, `{"name":"bob","preset":"read_only","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(bobToken.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String(), ""), http.StatusOK, "")
	bob, err := a.iam.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	// The sign-in rules hold for tokens too: a rule that refuses bob
	// refuses his token.
	admin, err := a.iam.GetUserByUsername(ctx, "root")
	if err != nil {
		t.Fatal(err)
	}
	rules := signin.New(a.db)
	a.srv.SignIn = rules
	rule, err := rules.Create(ctx, signin.Input{Name: "no bob", Priority: 1, Users: []uuid.UUID{bob.ID}, Action: signin.ActionDeny},
		admin, signin.Self{})
	if err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(bobToken.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String(), ""), http.StatusForbidden, "SIGN_IN_RULE")
	if err := rules.Delete(ctx, rule.ID, admin, signin.Self{}); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(bobToken.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String(), ""), http.StatusOK, "")
	a.srv.SignIn = nil
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateUser(ctx, bob.ID, iam.UserUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(bobToken.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String(), ""), http.StatusUnauthorized, "")
	// Re-enabling the account does not bring its tokens back.
	active := iam.StatusActive
	if _, err := a.iam.UpdateUser(ctx, bob.ID, iam.UserUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, a.withToken(bobToken.Secret, http.MethodGet, "/api/v1/orgs/"+acme.ID.String(), ""), http.StatusUnauthorized, "")

	// The trail names the token beside its user.
	var n int
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id = $1
			AND convert_from(envelope, 'UTF8') LIKE '%"display":"alice (API token bos_%'`, acme.ID).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("no audit event names the token")
	}
}
