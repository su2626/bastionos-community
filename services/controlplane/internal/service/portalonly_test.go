// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// TestPortalOnly covers the external members who have a portal (ADR-0043,
// amended 2026-12-19): once their organization declares a portal, their
// sessions opened inside end, their API tokens are refused, and they no
// longer sign in from inside. A user who is also an inside member of an
// organization keeps working from inside.
func TestPortalOnly(t *testing.T) {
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
	frank := a.user(acme.ID, "frank", "")
	gina := a.user(acme.ID, "gina", "")
	if err := a.iam.AddMember(ctx, beta.ID, gina.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, frank.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, gina.ID, true); err != nil {
		t.Fatal(err)
	}
	alice := a.login("alice")
	// No portal yet: external members work from inside as before.
	f, g := a.login("frank"), a.login("gina")
	tok := newToken(t, f, `{"name":"ci","preset":"read_only","expires_at":"`+in(1)+`"}`)
	expectStatus(t, a.withToken(tok.Secret, http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")

	rec := alice.do(http.MethodPost, "/api/v1/orgs/"+acme.ID.String()+"/relays",
		`{"name":"paris","address":"relay.example.com:7443","host_key":"`+testRelayKey("paris")+`"}`)
	expect(t, rec, http.StatusCreated, "")

	// frank, external in acme only, now comes in through the portal only.
	expect(t, f.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	expectStatus(t, a.withToken(tok.Secret, http.MethodGet, "/api/v1/orgs", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"frank","password":"password of frank"}`, nil),
		http.StatusUnauthorized, "INVALID_CREDENTIALS")
	// gina is an inside member of beta: she keeps working from inside.
	expect(t, g.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusOK, "")
	a.login("gina")
	// Marked internal again, frank signs in from inside.
	if _, err := a.iam.SetMemberExternal(ctx, acme.ID, frank.ID, false); err != nil {
		t.Fatal(err)
	}
	a.login("frank")
	expectStatus(t, a.withToken(tok.Secret, http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
}
