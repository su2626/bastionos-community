// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestReadOnlyOrganizations: an installation that holds several
// organizations keeps the first one usable in Community and the others
// readable only (ADR-0116); an Enterprise build whose license opens
// multi-org keeps them all usable.
func TestReadOnlyOrganizations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	main, err := a.iam.GetOrganizationBySlug(ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(main.ID, "mia", authz.RoleOrgAdmin)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	mia, alice, root := a.login("mia"), a.login("alice"), a.login("root")
	mainBase, acmeBase := "/api/v1/orgs/"+main.ID.String(), "/api/v1/orgs/"+acme.ID.String()

	// Made under Enterprise: every organization is usable.
	rec := alice.do(http.MethodPost, acmeBase+"/assets", `{"name":"web","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	var asset struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &asset)

	// Back to Community: acme is read-only, main and system are not.
	a.community()
	a.srv.Features = licensing.New(a.db)
	if ro, err := a.srv.OrgReadOnly(ctx, acme.ID); err != nil || !ro {
		t.Fatalf("acme read-only %v, %v", ro, err)
	}
	for _, o := range []uuid.UUID{main.ID, store.SystemOrgID} {
		if ro, err := a.srv.OrgReadOnly(ctx, o); err != nil || ro {
			t.Fatalf("%s read-only %v, %v", o, ro, err)
		}
	}
	rec = alice.do(http.MethodPost, acmeBase+"/assets", `{"name":"db","address":"10.0.0.2","platform":"linux"}`)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), "read-only") || !strings.Contains(rec.Body.String(), `"feature":"multi-org"`) {
		t.Fatalf("problem: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPatch, acmeBase+"/assets/"+asset.ID, `{"name":"web-2"}`), http.StatusForbidden, "EDITION_REQUIRED")
	// Readable, and what exists can still be disabled.
	expect(t, alice.do(http.MethodGet, acmeBase+"/assets", ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, acmeBase+"/assets/"+asset.ID, ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodPatch, acmeBase+"/assets/"+asset.ID, `{"status":"disabled"}`), http.StatusOK, "")
	// Access with what exists, and LDAP, are never gated (docs/ENGINEERING-RULES.md).
	// (No LDAP service in this harness: only the gate is checked.)
	if rec := alice.do(http.MethodPost, acmeBase+"/directories", `{"name":"Corp","flavor":"active_directory","url":"ldaps://dc1.corp.example","bind_dn":"cn=sync,dc=corp","user_base_dn":"dc=corp"}`); rec.Code == http.StatusForbidden {
		t.Fatalf("directory refused: %s", rec.Body)
	}
	expect(t, root.do(http.MethodPatch, acmeBase, `{"display_name":"Acme (old)"}`), http.StatusOK, "")
	// The first organization stays usable.
	expect(t, mia.do(http.MethodPost, mainBase+"/assets", `{"name":"db","address":"10.0.0.2","platform":"linux"}`), http.StatusCreated, "")

	// Disabling the first organization makes the next one usable.
	expect(t, root.do(http.MethodPatch, mainBase, `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPatch, acmeBase+"/assets/"+asset.ID, `{"status":"active"}`), http.StatusOK, "")

	// An Enterprise build: open again.
	a.multiOrg()
	a.srv.Features = nil
	expect(t, root.do(http.MethodPatch, mainBase, `{"status":"active"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPost, acmeBase+"/assets", `{"name":"db","address":"10.0.0.2","platform":"linux"}`), http.StatusCreated, "")
}
