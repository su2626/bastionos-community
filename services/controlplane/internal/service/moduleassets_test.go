// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// freezeSwitch freezes the installation while on.
type freezeSwitch struct{ on bool }

func (f *freezeSwitch) InstallationFrozen(context.Context) (*panicmode.Freeze, error) {
	if f.on {
		return &panicmode.Freeze{ID: uuid.New(), Scope: panicmode.ScopeInstallation}, nil
	}
	return nil, nil
}

// entitledModules entitles the modules it lists.
type entitledModules map[string]bool

func (e entitledModules) Entitled(_ context.Context, module string) (bool, error) {
	return e[module], nil
}

// TestModuleAssets covers the assets Infrastructure Discovery imports
// (ADR-0078): as whom, once per item, what a new import changes, and what
// the module reads back.
func TestModuleAssets(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.iam.CreateOrganization(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgOperator)
	bob := a.user(acme.ID, "bob", authz.RoleOrgAuditor)
	a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	carolS := a.login("carol")
	base := "/api/v1/orgs/" + acme.ID.String()

	inv := inventory.New(a.db)
	lic := entitledModules{"infrastructure-discovery": true}
	freeze := &freezeSwitch{}
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Authz: a.authz, Inventory: inv, Panic: freeze, Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	id := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/infrastructure-discovery", org: acme.ID}
	sa := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}
	elsewhere := &moduleClient{t: t, mux: mmux, peer: id.peer, org: other.ID}

	rec := carolS.do(http.MethodPost, base+"/nodes", `{"name":"Proxmox"}`)
	expect(t, rec, http.StatusCreated, "")
	node := decodeID(t, rec.Body.String())

	body := func(user uuid.UUID, key, name, address string) string {
		b, _ := json.Marshal(moduleapi.AssetImport{User: user, ExternalKey: key, Name: name, Address: address, Platform: "linux",
			Node: node, Description: "VM 101", Tags: []string{"proxmox"}})
		return string(b)
	}
	// Only Infrastructure Discovery, as a member who may change assets.
	expect(t, sa.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01", "10.0.0.1")), http.StatusForbidden, "FORBIDDEN")
	expect(t, id.do(http.MethodPost, "/assets", body(bob.ID, "pve:101", "web-01", "10.0.0.1")), http.StatusForbidden, "USER_NOT_ALLOWED")
	expect(t, id.do(http.MethodPost, "/assets", body(uuid.New(), "pve:101", "web-01", "10.0.0.1")), http.StatusForbidden, "USER_NOT_ALLOWED")
	expect(t, elsewhere.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01", "10.0.0.1")), http.StatusForbidden, "USER_NOT_ALLOWED")
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "", "web-01", "10.0.0.1")), http.StatusBadRequest, "")
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:\n101", "web-01", "10.0.0.1")), http.StatusBadRequest, "INVALID_ASSET")
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01", "not an address")), http.StatusBadRequest, "INVALID_ASSET")
	expect(t, id.do(http.MethodPost, "/assets", `{"user_id":"`+alice.ID.String()+`","external_key":"k","unknown":1}`), http.StatusBadRequest, "")

	// The first import creates the asset in the node chosen.
	rec = id.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01", "10.0.0.1"))
	expect(t, rec, http.StatusCreated, "")
	first := decode[moduleapi.ImportedAsset](t, rec)
	if !first.Created || first.Name != "web-01" || first.Status != "active" {
		t.Fatalf("imported: %s", rec.Body)
	}
	rec = carolS.do(http.MethodGet, base+"/assets/"+first.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), node.String()) || !strings.Contains(rec.Body.String(), `"proxmox"`) {
		t.Fatalf("asset: %s", rec.Body)
	}

	// An administrator moves it, tags it and disables it; the next import
	// follows the source for its name and address and keeps the rest.
	expect(t, carolS.do(http.MethodPatch, base+"/assets/"+first.ID.String(), `{"node_id":"00000000-0000-0000-0000-000000000000","tags":["prod"],"status":"disabled"}`),
		http.StatusOK, "")
	rec = id.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01b", "10.0.0.2"))
	expect(t, rec, http.StatusOK, "")
	again := decode[moduleapi.ImportedAsset](t, rec)
	if again.Created || again.ID != first.ID || again.Name != "web-01b" || again.Status != "disabled" {
		t.Fatalf("again: %s", rec.Body)
	}
	rec = carolS.do(http.MethodGet, base+"/assets/"+first.ID.String(), "")
	if s := rec.Body.String(); !strings.Contains(s, `"10.0.0.2"`) || !strings.Contains(s, `"prod"`) || strings.Contains(s, node.String()) {
		t.Fatalf("refreshed: %s", s)
	}
	// Unchanged, nothing is written.
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01b", "10.0.0.2")), http.StatusOK, "")

	// Another item with a taken name, or in a node that does not exist.
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:102", "WEB-01B", "10.0.0.3")), http.StatusConflict, "NAME_TAKEN")
	b, _ := json.Marshal(moduleapi.AssetImport{User: alice.ID, ExternalKey: "pve:103", Name: "db-01", Address: "10.0.0.4", Platform: "linux", Node: uuid.New()})
	expect(t, id.do(http.MethodPost, "/assets", string(b)), http.StatusNotFound, "NOT_FOUND")

	// The module reads back what it imported, not what it did not.
	rec = id.do(http.MethodPost, "/assets/lookup", `{"external_keys":["pve:101","pve:102","pve:103"]}`)
	expect(t, rec, http.StatusOK, "")
	found := decode[moduleapi.AssetLookupResult](t, rec)
	if len(found.Items) != 1 || found.Items[0].ExternalKey != "pve:101" || found.Items[0].ID != first.ID || found.Items[0].Status != "disabled" {
		t.Fatalf("lookup: %s", rec.Body)
	}
	expect(t, elsewhere.do(http.MethodPost, "/assets/lookup", `{"external_keys":["pve:101"]}`), http.StatusOK, "")
	keys := make([]string, inventory.MaxImportKeys+1)
	for i := range keys {
		keys[i] = "k"
	}
	kb, _ := json.Marshal(moduleapi.AssetLookup{ExternalKeys: keys})
	expect(t, id.do(http.MethodPost, "/assets/lookup", string(kb)), http.StatusBadRequest, "")

	// Frozen, the installation imports nothing; the module still reads.
	freeze.on = true
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:104", "app-01", "10.0.0.5")), http.StatusLocked, "FROZEN")
	expect(t, id.do(http.MethodPost, "/assets/lookup", `{"external_keys":["pve:101"]}`), http.StatusOK, "")
	freeze.on = false

	// Deleted, the asset is forgotten: the next import creates it again.
	expect(t, carolS.do(http.MethodDelete, base+"/assets/"+first.ID.String(), ""), http.StatusNoContent, "")
	rec = id.do(http.MethodPost, "/assets", body(alice.ID, "pve:101", "web-01", "10.0.0.1"))
	expect(t, rec, http.StatusCreated, "")
	if decode[moduleapi.ImportedAsset](t, rec).ID == first.ID {
		t.Fatal("same asset after delete")
	}

	// Not entitled, nothing is imported; reading back stays open.
	delete(lic, "infrastructure-discovery")
	expect(t, id.do(http.MethodPost, "/assets", body(alice.ID, "pve:104", "app-01", "10.0.0.5")), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, id.do(http.MethodPost, "/assets/lookup", `{"external_keys":["pve:101"]}`), http.StatusOK, "")

	// The audit chain names the member and the module.
	rec = carolS.do(http.MethodGet, base+"/audit-events?limit=100", "")
	expect(t, rec, http.StatusOK, "")
	if s := rec.Body.String(); !strings.Contains(s, `"external_key":"pve:101"`) || !strings.Contains(s, `"module":"infrastructure-discovery"`) {
		t.Fatalf("audit: %s", s)
	}
}

// TestDiscoveryOperations: the console's Infrastructure Discovery
// operations, forwarded with the caller's asset permissions; changing
// anything needs the module entitled, listing and deleting a source do
// not.
func TestDiscoveryOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	a.user(acme.ID, "dave", authz.RoleOrgAuditor)
	aliceC, bobC, daveC := a.login("alice"), a.login("bob"), a.login("dave")
	base := "/api/v1/orgs/" + acme.ID.String()
	fake := newFakeModule(t)
	a.srv.Modules = fake.modules
	// This license does not entitle Infrastructure Discovery.
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)

	src := `{"name":"PVE","kind":"proxmox","url":"https://pve:8006","credential":"root@pam!b=x"}`
	expect(t, bobC.do(http.MethodGet, base+"/discovery-sources", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, daveC.do(http.MethodPost, base+"/discovery-sources", src), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-sources", `{"name":"x","kind":"ldap","url":"https://x"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodGet, base+"/discovery-items?state=lost", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-items/import", `{"item_ids":["x"]}`), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, daveC.do(http.MethodGet, base+"/discovery-sources?limit=5", ""), http.StatusOK, "")
	r, _ := fake.last()
	if r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/discovery-sources" || r.Header.Get(modules.HeaderPermissions) != "assets:read" ||
		r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	source := uuid.NewString()
	expect(t, aliceC.do(http.MethodGet, base+"/discovery-items?source_id="+source+"&state=changed&q=web", ""), http.StatusOK, "")
	r, _ = fake.last()
	if q := r.URL.Query(); r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/discovery-items" || q.Get("source_id") != source ||
		q.Get("state") != "changed" || q.Get("q") != "web" || r.Header.Get(modules.HeaderPermissions) != "assets:read,assets:write" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	expect(t, aliceC.do(http.MethodGet, base+"/discovery-syncs?source_id="+source, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/discovery-syncs" || r.URL.Query().Get("source_id") != source {
		t.Fatalf("forwarded: %s", r.URL)
	}
	expect(t, aliceC.do(http.MethodGet, base+"/discovery-sources/"+source, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/discovery-sources/"+source {
		t.Fatalf("forwarded: %s", r.URL)
	}

	// Not entitled: nothing changes, but a source (and its credential) can
	// be deleted.
	calls := fake.calls()
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-sources", src), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPut, base+"/discovery-sources/"+source, src), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-sources/"+source+"/sync", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-items/import", `{"source_id":"`+source+`"}`), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/discovery-items/ignore", `{"item_ids":["`+source+`"],"ignored":true}`),
		http.StatusForbidden, "MODULE_NOT_ENTITLED")
	if fake.calls() != calls {
		t.Fatal("an operation not entitled reached the module")
	}
	fake.set(http.StatusNoContent, "application/json", ``)
	expect(t, aliceC.do(http.MethodDelete, base+"/discovery-sources/"+source, ""), http.StatusNoContent, "")
	if r, _ = fake.last(); r.Method != http.MethodDelete || r.URL.Path != "/module/v1/orgs/"+acme.ID.String()+"/discovery-sources/"+source {
		t.Fatalf("forwarded: %s %s", r.Method, r.URL)
	}
}
