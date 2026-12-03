// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/directory"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// adminReads are the administrative reads of an organization: none of them
// is open to a member without a role, nor to an administrator of another
// organization. {org} is replaced by the organization's ID.
var adminReads = []string{
	"/orgs/{org}/members",
	"/orgs/{org}/groups",
	"/orgs/{org}/role-bindings",
	"/orgs/{org}/audit-events",
	"/orgs/{org}/inventory/summary",
	"/orgs/{org}/asset-tags",
	"/orgs/{org}/nodes",
	"/orgs/{org}/assets",
	"/orgs/{org}/accounts",
	"/orgs/{org}/account-templates",
	"/orgs/{org}/zones",
	"/orgs/{org}/connectors",
	"/orgs/{org}/relays",
	"/orgs/{org}/access-policies",
	"/orgs/{org}/command-policies",
	"/orgs/{org}/masking-policies",
	"/orgs/{org}/connections",
	"/orgs/{org}/connection-activity",
	"/orgs/{org}/directories",
	"/orgs/{org}/identity-providers",
}

// detailReads are the reads of one member and of one connection of
// another user. {member} and {conn} are replaced by records that exist, so
// a refusal comes from the permission check and not from a missing row.
var detailReads = []string{
	"/orgs/{org}/members/{member}",
	"/orgs/{org}/connections/{conn}",
	"/orgs/{org}/connections/{conn}/recordings",
	"/orgs/{org}/connections/{conn}/transfers",
	"/orgs/{org}/connections/{conn}/commands",
	"/orgs/{org}/connections/{conn}/shares",
}

// TestRolelessMemberAndForeignAdminAreRefused checks, on the real API, that
// a member without a role reads nothing administrative in their own
// organization, and that the administrator of one organization reads and
// changes nothing in another.
func TestRolelessMemberAndForeignAdminAreRefused(t *testing.T) {
	a := newTestAPI(t)
	inv := inventory.New(a.db)
	conns := connect.New(a.db, inv)
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	conns.Vault = v
	a.srv.Connections = conns
	a.srv.Directories = directory.New(a.db)
	a.srv.License = licensing.New(a.db)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "plain", "")
	a.user(acme.ID, "boss", authz.RoleOrgAdmin)
	worker := a.user(acme.ID, "worker", "")
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	victim := a.user(beta.ID, "victim", "")

	// A connection of another member of acme, opened through the gateway.
	boss := a.login("boss")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := boss.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = boss.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, boss.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+worker.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "worker", Password: "password of worker", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session,
		Account: "root", Asset: "web-01", Protocol: "ssh", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	conn := decode[gatewayapi.Grant](t, rec).ID
	details := func() []string {
		out := make([]string, 0, len(detailReads))
		r := strings.NewReplacer("{org}", acme.ID.String(), "{member}", worker.ID.String(), "{conn}", conn.String())
		for _, p := range detailReads {
			out = append(out, "/api/v1"+r.Replace(p))
		}
		return out
	}()

	refused := func(t *testing.T, s *session, method, path, body string) {
		t.Helper()
		rec := s.do(method, path, body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: got %d, want 403 or 404: %s", method, path, rec.Code, rec.Body)
		}
	}

	t.Run("member without a role", func(t *testing.T) {
		s := a.login("plain")
		for _, p := range adminReads {
			refused(t, s, http.MethodGet, "/api/v1"+strings.ReplaceAll(p, "{org}", acme.ID.String()), "")
		}
		// Nor the member or the connection of someone else, which exist.
		for _, p := range details {
			refused(t, s, http.MethodGet, p, "")
		}
		for _, p := range []string{"/users", "/users/" + victim.ID.String(), "/orgs/" + store.SystemOrgID.String() + "/audit-events"} {
			refused(t, s, http.MethodGet, "/api/v1"+p, "")
		}
		refused(t, s, http.MethodPost, "/api/v1/orgs", `{"slug":"mine","display_name":"Mine"}`)
		refused(t, s, http.MethodPost, "/api/v1/orgs/"+acme.ID.String()+"/role-bindings", `{"role":"org_admin","user_id":"`+victim.ID.String()+`"}`)
		// Their permissions are the member's only, and the organizations
		// they see are their own.
		rec := s.do(http.MethodGet, "/api/v1/orgs/"+acme.ID.String()+"/permissions", "")
		expect(t, rec, http.StatusOK, "")
		if got := strings.TrimSpace(rec.Body.String()); got != `{"permissions":["organization:read"]}` {
			t.Errorf("permissions: %s", got)
		}
		rec = s.do(http.MethodGet, "/api/v1/orgs", "")
		expect(t, rec, http.StatusOK, "")
		if strings.Contains(rec.Body.String(), beta.ID.String()) || strings.Contains(rec.Body.String(), store.SystemOrgID.String()) {
			t.Errorf("organizations of others listed: %s", rec.Body)
		}
	})

	t.Run("administrator of another organization", func(t *testing.T) {
		s := a.login("boss")
		// Sanity: the administrator does read their own organization, so
		// the refusals below are not unknown paths.
		own := details
		for _, p := range adminReads {
			own = append(own, "/api/v1"+strings.ReplaceAll(p, "{org}", acme.ID.String()))
		}
		for _, path := range own {
			if rec := s.do(http.MethodGet, path, ""); rec.Code != http.StatusOK {
				t.Errorf("own %s: got %d: %s", path, rec.Code, rec.Body)
			}
		}
		// The administrator of beta reads none of these existing records.
		zed := a.login("zed")
		for _, p := range details {
			refused(t, zed, http.MethodGet, p, "")
		}
		for _, p := range adminReads {
			refused(t, s, http.MethodGet, "/api/v1"+strings.ReplaceAll(p, "{org}", beta.ID.String()), "")
		}
		org := "/api/v1/orgs/" + beta.ID.String()
		refused(t, s, http.MethodGet, org, "")
		refused(t, s, http.MethodPatch, org, `{"display_name":"Taken"}`)
		refused(t, s, http.MethodPost, org+"/members", `{"username":"intruder","display_name":"Intruder"}`)
		refused(t, s, http.MethodPut, org+"/members/"+victim.ID.String()+"/password", `{"password":"a long enough password"}`)
		refused(t, s, http.MethodPost, org+"/role-bindings", `{"role":"org_admin","user_id":"`+victim.ID.String()+`"}`)
		refused(t, s, http.MethodPost, org+"/groups", `{"name":"intruders"}`)
		// Nor installation-wide: no other user, no new organization, no
		// way to add a user of another organization to their own.
		refused(t, s, http.MethodGet, "/api/v1/users", "")
		refused(t, s, http.MethodPost, "/api/v1/orgs", `{"slug":"mine","display_name":"Mine"}`)
		refused(t, s, http.MethodPut, "/api/v1/orgs/"+acme.ID.String()+"/members/"+victim.ID.String(), "")
		members, _, err := a.iam.ListMembers(ctx, beta.ID, iam.Page{Limit: 10}, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if len(members) != 2 {
			t.Errorf("beta members changed: %+v", members)
		}
	})
}
