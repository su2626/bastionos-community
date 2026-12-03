// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// TestMyAccess covers the workspace's list: every protocol at once, the
// filters, and members only.
func TestMyAccess(t *testing.T) {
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
	aliceID := a.user(acme.ID, "alice", authz.RoleOrgAdmin).ID.String()
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, zed := a.login("alice"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"srv-win-rdp","address":"10.20.30.123","platform":"windows"}`)
	expect(t, rec, http.StatusCreated, "")
	win := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets/"+win.String()+"/accounts", `{"username":"SuTecost","credential_type":"password"}`), http.StatusCreated, "")
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets/"+web.String()+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"RDP","effect":"allow","protocols":["rdp"],"subjects":{"users":["`+aliceID+`"]},"targets":{"assets":["`+win.String()+`","`+web.String()+`"]}}`),
		http.StatusCreated, "")

	type page struct {
		Items []struct {
			Name   string `json:"name"`
			Access []struct {
				Protocol string `json:"protocol"`
				Port     int    `json:"port"`
				Accounts []struct {
					Username string   `json:"username"`
					Actions  []string `json:"actions"`
				} `json:"accounts"`
			} `json:"access"`
		} `json:"items"`
		Total     int            `json:"total"`
		Platforms map[string]int `json:"platforms"`
	}
	// The policy names RDP only: the desktop is listed, web-01 (SSH) not.
	got := decode[page](t, alice.do(http.MethodGet, base+"/my-access", ""))
	if got.Total != 1 || len(got.Items) != 1 || got.Items[0].Name != "srv-win-rdp" || len(got.Items[0].Access) != 1 ||
		got.Items[0].Access[0].Protocol != "rdp" || got.Items[0].Access[0].Port != 3389 || got.Items[0].Access[0].Accounts[0].Username != "SuTecost" ||
		got.Platforms["windows"] != 1 {
		t.Fatalf("alice's access: %+v", got)
	}
	if got := decode[page](t, alice.do(http.MethodGet, base+"/my-access?q=nothing", "")); got.Total != 0 || len(got.Items) != 0 {
		t.Errorf("no match: %+v", got)
	}
	if got := decode[page](t, alice.do(http.MethodGet, base+"/my-access?platform=linux", "")); got.Total != 0 || got.Platforms["windows"] != 1 {
		t.Errorf("by platform: %+v", got)
	}
	expect(t, alice.do(http.MethodGet, base+"/my-access?limit=0", ""), http.StatusBadRequest, "")
	expect(t, zed.do(http.MethodGet, base+"/my-access", ""), http.StatusNotFound, "NOT_FOUND")
}
