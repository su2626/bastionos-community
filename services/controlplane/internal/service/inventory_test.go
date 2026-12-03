// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

func TestInventoryEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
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
	root, alice, audrey, bob, bea := a.login("root"), a.login("alice"), a.login("audrey"), a.login("bob"), a.login("bea")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := bob.do(http.MethodGet, "/api/v1/platforms", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"id":"postgresql"`) {
		t.Errorf("platforms %s", rec.Body)
	}

	// Nodes.
	rec = alice.do(http.MethodPost, base+"/nodes", `{"name":"Production"}`)
	expect(t, rec, http.StatusCreated, "")
	prod := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/nodes", `{"name":"Web","parent_id":"`+prod.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	web := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/nodes", `{"name":"production"}`), http.StatusConflict, "NODE_NAME_TAKEN")
	expect(t, alice.do(http.MethodPatch, base+"/nodes/"+prod.String(), `{"parent_id":"`+web.String()+`"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, bea.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/nodes", `{"name":"x","parent_id":"`+prod.String()+`"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, audrey.do(http.MethodGet, base+"/nodes", ""), http.StatusOK, "")
	expect(t, audrey.do(http.MethodPost, base+"/nodes", `{"name":"Mine"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bob.do(http.MethodGet, base+"/nodes", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodGet, base+"/nodes", ""), http.StatusNotFound, "NOT_FOUND")

	// Assets: idempotent creation, defaults, validation.
	hdr := map[string]string{"Idempotency-Key": "asset-web-01-0001"}
	body := `{"name":"web-01","address":"Web-01.example.com","platform":"linux","node_id":"` + web.String() + `"}`
	first := a.do(alice, http.MethodPost, base+"/assets", body, hdr)
	expect(t, first, http.StatusCreated, "")
	if !strings.Contains(first.Body.String(), `"address":"web-01.example.com"`) || !strings.Contains(first.Body.String(), `{"name":"ssh","port":22}`) {
		t.Errorf("created %s", first.Body)
	}
	replay := a.do(alice, http.MethodPost, base+"/assets", body, hdr)
	if replay.Code != http.StatusCreated || replay.Body.String() != first.Body.String() {
		t.Errorf("replay %d %s", replay.Code, replay.Body)
	}
	asset := decodeID(t, first.Body.String())
	assetPath := base + "/assets/" + asset.String()
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"WEB-01","address":"10.0.0.1","platform":"linux"}`), http.StatusConflict, "ASSET_NAME_TAKEN")
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"x","address":"ssh://10.0.0.1","platform":"linux"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"x","address":"10.0.0.1","platform":"plan9"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"x","address":"10.0.0.1","platform":"linux","protocols":[{"name":"rdp","port":3389}]}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, audrey.do(http.MethodPost, base+"/assets", `{"name":"x","address":"10.0.0.1","platform":"linux"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, root.do(http.MethodPost, "/api/v1/orgs/"+uuid.NewString()+"/assets", `{"name":"x","address":"10.0.0.1","platform":"linux"}`), http.StatusNotFound, "NOT_FOUND")

	rec = audrey.do(http.MethodGet, base+"/assets?q=EXAMPLE&node_id="+web.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), asset.String()) {
		t.Errorf("search %s", rec.Body)
	}
	expect(t, bea.do(http.MethodGet, assetPath, ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bea.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/assets/"+asset.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodPatch, assetPath, `{"protocols":[{"name":"ssh","port":2222}],"description":"front"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPatch, assetPath, `{"platform":"windows"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPatch, assetPath, `{"platform":"postgresql"}`), http.StatusBadRequest, "VALIDATION_FAILED")

	// A node with an asset is not deleted; moving the asset out frees it.
	expect(t, alice.do(http.MethodDelete, base+"/nodes/"+web.String(), ""), http.StatusConflict, "NODE_NOT_EMPTY")
	expect(t, alice.do(http.MethodPatch, assetPath, `{"node_id":"00000000-0000-0000-0000-000000000000"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodDelete, base+"/nodes/"+web.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, base+"/nodes/"+web.String(), ""), http.StatusNotFound, "NOT_FOUND")

	// Accounts: never a secret, unique per asset, the asset part of the
	// idempotent request. The asset counts its active accounts.
	if rec = alice.do(http.MethodGet, assetPath, ""); !strings.Contains(rec.Body.String(), `"active_accounts":0`) {
		t.Errorf("asset without account: %s", rec.Body)
	}
	rec = alice.do(http.MethodPost, assetPath+"/accounts", `{"username":"root","credential_type":"ssh_key","privileged":true}`)
	expect(t, rec, http.StatusCreated, "")
	if !strings.Contains(rec.Body.String(), `"has_secret":false`) {
		t.Errorf("account %s", rec.Body)
	}
	account := decodeID(t, rec.Body.String())
	if rec = alice.do(http.MethodGet, base+"/assets", ""); !strings.Contains(rec.Body.String(), `"active_accounts":1`) {
		t.Errorf("asset with an account: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPost, assetPath+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusConflict, "ACCOUNT_TAKEN")
	expect(t, alice.do(http.MethodPost, assetPath+"/accounts", `{"username":"root","credential_type":"password","secret":"hunter2"}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPost, base+"/assets/"+uuid.NewString()+"/accounts", `{"username":"x","credential_type":"password"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, audrey.do(http.MethodGet, assetPath+"/accounts", ""), http.StatusOK, "")
	expect(t, audrey.do(http.MethodGet, base+"/accounts/"+account.String(), ""), http.StatusOK, "")
	expect(t, audrey.do(http.MethodPatch, base+"/accounts/"+account.String(), `{"privileged":false}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodPatch, base+"/accounts/"+account.String(), `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, bea.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/accounts/"+account.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, bea.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/assets/"+asset.String()+"/accounts", ""), http.StatusNotFound, "NOT_FOUND")
	ahdr := map[string]string{"Idempotency-Key": "account-admin-0001"}
	expect(t, a.do(alice, http.MethodPost, assetPath+"/accounts", `{"username":"admin","credential_type":"password"}`, ahdr), http.StatusCreated, "")
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-02","address":"10.0.0.2","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	other := decodeID(t, rec.Body.String())
	expect(t, a.do(alice, http.MethodPost, base+"/assets/"+other.String()+"/accounts", `{"username":"admin","credential_type":"password"}`, ahdr), http.StatusConflict, "IDEMPOTENCY_KEY_REUSED")

	// Never-used assets and accounts can be deleted, the asset with its
	// accounts.
	expect(t, audrey.do(http.MethodDelete, base+"/assets/"+other.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, audrey.do(http.MethodDelete, base+"/accounts/"+account.String(), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodDelete, "/api/v1/orgs/"+beta.ID.String()+"/assets/"+other.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodDelete, base+"/accounts/"+account.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, base+"/accounts/"+account.String(), ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodDelete, base+"/assets/"+other.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, base+"/assets/"+other.String(), ""), http.StatusNotFound, "NOT_FOUND")

	// Every change is in the organization's audit trail.
	events := a.auditEvents(alice, acme.ID)
	for _, want := range []struct{ resource, action string }{
		{"node", "create"}, {"node", "delete"}, {"asset", "create"}, {"asset", "update"}, {"account", "create"}, {"account", "update"},
		{"asset", "delete"}, {"account", "delete"},
	} {
		if events.find("bastionos.audit.admin.change/v1", want.resource, want.action) == nil {
			t.Errorf("no audit event for %s %s", want.resource, want.action)
		}
	}
}
