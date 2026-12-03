// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// TestMyTargets covers the list of what a member may open: any member,
// whatever the roles, sees only the accounts the policies grant and the
// nodes that hold them.
func TestMyTargets(t *testing.T) {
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
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "carol", "")
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, bobC, carol, zed := a.login("alice"), a.login("bob"), a.login("carol"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/nodes", `{"name":"production"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/nodes", `{"name":"secret"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","node_id":"`+prod.String()+`","protocols":[{"name":"ssh","port":2222}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","actions":["connect","download"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"nodes":["`+prod.String()+`"]}}`),
		http.StatusCreated, "")

	rec = bobC.do(http.MethodGet, base+"/my-targets", "")
	expect(t, rec, http.StatusOK, "")
	got := decode[struct {
		Assets []struct {
			Name     string `json:"name"`
			NodeID   string `json:"node_id"`
			SSHPort  int    `json:"ssh_port"`
			Accounts []struct {
				Username string   `json:"username"`
				Actions  []string `json:"actions"`
			} `json:"accounts"`
		} `json:"assets"`
		Nodes []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"nodes"`
		Truncated  bool `json:"truncated"`
		SSHGateway struct {
			Host *string `json:"host"`
			Port int     `json:"port"`
		} `json:"ssh_gateway"`
	}](t, rec)
	if got.SSHGateway.Host != nil || got.SSHGateway.Port != 22 {
		t.Fatalf("default gateway endpoint: %+v", got.SSHGateway)
	}
	if len(got.Assets) != 1 || got.Assets[0].Name != "web-01" || got.Assets[0].NodeID != prod.String() || got.Assets[0].SSHPort != 2222 ||
		len(got.Assets[0].Accounts) != 1 || strings.Join(got.Assets[0].Accounts[0].Actions, ",") != "connect,download" || got.Truncated {
		t.Fatalf("bob's targets: %+v", got)
	}
	if len(got.Nodes) != 1 || got.Nodes[0].Name != "production" {
		t.Fatalf("bob's nodes, without the secret one: %+v", got.Nodes)
	}

	// The configured gateway endpoint is what the console prints.
	a.srv.SSHPublicHost, a.srv.SSHPublicPort = "bastion.example.com", 2222
	gw := decode[struct {
		SSHGateway struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"ssh_gateway"`
	}](t, bobC.do(http.MethodGet, base+"/my-targets", ""))
	if gw.SSHGateway.Host != "bastion.example.com" || gw.SSHGateway.Port != 2222 {
		t.Fatalf("configured gateway endpoint: %+v", gw.SSHGateway)
	}

	// A member without access gets an empty list; the administrator too,
	// since no policy names her; another organization's admin gets 404.
	for _, s := range []*session{carol, alice} {
		rec = s.do(http.MethodGet, base+"/my-targets", "")
		expect(t, rec, http.StatusOK, "")
		if !strings.Contains(rec.Body.String(), `"assets":[]`) || !strings.Contains(rec.Body.String(), `"nodes":[]`) {
			t.Errorf("no access: %s", rec.Body)
		}
	}
	expect(t, zed.do(http.MethodGet, base+"/my-targets", ""), http.StatusNotFound, "NOT_FOUND")
}
