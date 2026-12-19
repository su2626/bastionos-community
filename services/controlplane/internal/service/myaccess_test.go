// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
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
	rec = alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"RDP","effect":"allow","protocols":["rdp"],"subjects":{"users":["`+aliceID+`"]},"targets":{"assets":["`+win.String()+`","`+web.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	rdp := decodeID(t, rec.Body.String())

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

	// An administrator sees alice's access, with the rules behind it; an
	// operator (no policies:read) may not, another organization not at all.
	type ruled struct {
		Items []struct {
			Access []struct {
				Accounts []struct {
					PolicyIDs []string `json:"policy_ids"`
				} `json:"accounts"`
			} `json:"access"`
		} `json:"items"`
	}
	a.user(acme.ID, "olga", authz.RoleOrgOperator)
	olga := a.login("olga")
	r := decode[ruled](t, alice.do(http.MethodGet, base+"/members/"+aliceID+"/access", ""))
	if len(r.Items) != 1 || len(r.Items[0].Access) != 1 || len(r.Items[0].Access[0].Accounts) != 1 ||
		len(r.Items[0].Access[0].Accounts[0].PolicyIDs) != 1 || r.Items[0].Access[0].Accounts[0].PolicyIDs[0] != rdp.String() {
		t.Errorf("alice's access by rule: %+v", r)
	}
	if mine := alice.do(http.MethodGet, base+"/my-access", "").Body.String(); strings.Contains(mine, "policy_ids") {
		t.Errorf("my-access names the rules: %s", mine)
	}
	expect(t, alice.do(http.MethodGet, base+"/members/"+aliceID+"/access?source_ip=nope", ""), http.StatusBadRequest, "")
	expect(t, olga.do(http.MethodGet, base+"/members/"+aliceID+"/access", ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, base+"/members/"+aliceID+"/access", ""), http.StatusNotFound, "NOT_FOUND")
}
