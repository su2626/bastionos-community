// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

func TestAssetTagsEndpoints(t *testing.T) {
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
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	a.user(acme.ID, "bob", "")
	a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, audrey, bob, bea := a.login("alice"), a.login("audrey"), a.login("bob"), a.login("bea")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","tags":["Prod","linux"]}`)
	expect(t, rec, http.StatusCreated, "")
	if !strings.Contains(rec.Body.String(), `"tags":["linux","prod"]`) {
		t.Fatalf("created %s", rec.Body)
	}
	web := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"db-01","address":"10.0.0.2","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	if !strings.Contains(rec.Body.String(), `"tags":[]`) {
		t.Fatalf("no tags %s", rec.Body)
	}
	db1 := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"x","address":"10.0.0.3","platform":"linux","tags":["bad tag"]}`),
		http.StatusBadRequest, "VALIDATION_FAILED")

	rec = alice.do(http.MethodPatch, base+"/assets/"+db1.String(), `{"tags":["prod","postgres"]}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"tags":["postgres","prod"]`) {
		t.Fatalf("updated %s", rec.Body)
	}
	expect(t, audrey.do(http.MethodPatch, base+"/assets/"+web.String(), `{"tags":[]}`), http.StatusForbidden, "FORBIDDEN")

	// Search by tags: every tag must match.
	rec = audrey.do(http.MethodGet, base+"/assets?tag=prod&tag=linux", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, `"web-01"`) || strings.Contains(body, `"db-01"`) {
		t.Fatalf("prod and linux %s", body)
	}
	rec = audrey.do(http.MethodGet, base+"/assets?tag=PROD", "")
	if body := rec.Body.String(); !strings.Contains(body, `"web-01"`) || !strings.Contains(body, `"db-01"`) {
		t.Fatalf("prod %s", body)
	}
	expect(t, audrey.do(http.MethodGet, base+"/assets?tag=bad%20tag", ""), http.StatusBadRequest, "VALIDATION_FAILED")

	// Tag suggestions.
	rec = audrey.do(http.MethodGet, base+"/asset-tags", "")
	expect(t, rec, http.StatusOK, "")
	if rec.Body.String() != `{"items":[{"assets":1,"tag":"linux"},{"assets":1,"tag":"postgres"},{"assets":2,"tag":"prod"}]}`+"\n" {
		t.Fatalf("tags %s", rec.Body)
	}
	rec = audrey.do(http.MethodGet, base+"/asset-tags?prefix=po", "")
	if !strings.Contains(rec.Body.String(), `"postgres"`) || strings.Contains(rec.Body.String(), `"prod"`) {
		t.Fatalf("prefix %s", rec.Body)
	}
	expect(t, bob.do(http.MethodGet, base+"/asset-tags", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodGet, base+"/asset-tags", ""), http.StatusNotFound, "NOT_FOUND")
}
