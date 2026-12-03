// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

func TestAccountTemplateEndpoints(t *testing.T) {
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
	a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, audrey, bea := a.login("alice"), a.login("audrey"), a.login("bea")
	v := &recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}
	a.srv.Vault = v
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/nodes", `{"name":"prod"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	for _, name := range []string{"web-01", "web-02"} {
		expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"`+name+`.lan","platform":"linux","node_id":"`+prod.String()+`"}`), http.StatusCreated, "")
	}

	// nimda is defined once, with its password, then given to the prod
	// folder: both assets get an account that uses the template's secret.
	rec = alice.do(http.MethodPost, base+"/account-templates", `{"username":"nimda","credential_type":"password","privileged":true}`)
	expect(t, rec, http.StatusCreated, "")
	tpl := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/account-templates", `{"name":"Nimda","username":"x","credential_type":"password"}`), http.StatusConflict, "TEMPLATE_NAME_TAKEN")
	expect(t, alice.do(http.MethodPut, base+"/account-templates/"+tpl.String()+"/secret", `{"password":"shared password of nimda"}`), http.StatusNoContent, "")
	if v.data[inventory.TemplateSecretPath(acme.ID, tpl)]["password"] != "shared password of nimda" {
		t.Fatalf("template secret not stored: %v", v.data)
	}
	rec = alice.do(http.MethodPost, base+"/account-templates/"+tpl.String()+"/apply", `{"nodes":["`+prod.String()+`"]}`)
	expect(t, rec, http.StatusOK, "")
	if strings.Count(rec.Body.String(), `"outcome":"created"`) != 2 {
		t.Fatalf("apply: %s", rec.Body)
	}
	rec = alice.do(http.MethodGet, base+"/accounts?template_id="+tpl.String(), "")
	expect(t, rec, http.StatusOK, "")
	var page struct {
		Items []struct {
			AssetName          string `json:"asset_name"`
			HasSecret          bool   `json:"has_secret"`
			SecretFromTemplate bool   `json:"secret_from_template"`
			TemplateID         string `json:"template_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 2 {
		t.Fatalf("org accounts: %s", rec.Body)
	}
	for _, it := range page.Items {
		if !it.HasSecret || !it.SecretFromTemplate || it.TemplateID != tpl.String() {
			t.Errorf("account %+v", it)
		}
	}
	rec = alice.do(http.MethodGet, base+"/account-templates", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"accounts":2`) || !strings.Contains(rec.Body.String(), `"following":2`) || strings.Contains(rec.Body.String(), "s3cret") {
		t.Errorf("list: %s", rec.Body)
	}

	// An auditor reads, never writes; another organization sees nothing.
	expect(t, audrey.do(http.MethodGet, base+"/account-templates/"+tpl.String(), ""), http.StatusOK, "")
	expect(t, audrey.do(http.MethodPost, base+"/account-templates/"+tpl.String()+"/apply", `{"nodes":["`+prod.String()+`"]}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, audrey.do(http.MethodPut, base+"/account-templates/"+tpl.String()+"/secret", `{"password":"x"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodGet, base+"/account-templates", ""), http.StatusNotFound, "NOT_FOUND")
	betaBase := "/api/v1/orgs/" + beta.ID.String()
	expect(t, bea.do(http.MethodGet, betaBase+"/account-templates/"+tpl.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bea.do(http.MethodPost, betaBase+"/account-templates/"+tpl.String()+"/apply", `{"nodes":["`+prod.String()+`"]}`), http.StatusNotFound, "NOT_FOUND")

	// Used: only disabled; disabled: not applied; empty request refused.
	expect(t, alice.do(http.MethodDelete, base+"/account-templates/"+tpl.String(), ""), http.StatusConflict, "TEMPLATE_IN_USE")
	expect(t, alice.do(http.MethodPost, base+"/account-templates/"+tpl.String()+"/apply", `{}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPost, base+"/account-templates/"+tpl.String()+"/apply", `{"nodes":["`+prod.String()+`"]}`), http.StatusConflict, "TEMPLATE_DISABLED")
	expect(t, alice.do(http.MethodPatch, base+"/account-templates/"+tpl.String(), `{"credential_type":"ssh_key"}`), http.StatusConflict, "ACCOUNT_HAS_SECRET")
}
