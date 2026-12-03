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

// TestEditionRequired: a function the license does not open refuses new
// configuration with EDITION_REQUIRED; what exists stays readable and local
// accounts still sign in (ADR-0098). The Enterprise build's test drives the
// same with single sign-on configured.
func TestEditionRequired(t *testing.T) {
	a := newTestAPI(t)
	a.community()
	ctx := t.Context()
	// The organization made at installation (migration 0082).
	acme, err := a.iam.GetOrganizationBySlug(ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	aliceUser := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	alice, root := a.login("alice"), a.login("root")

	base := "/api/v1/orgs/" + acme.ID.String()
	provider := `{"name":"Corporate","issuer":"https://idp.example","client_id":"bastion","show_on_login":true}`

	// No license: Community.
	a.srv.Features = licensing.New(a.db)
	rec := alice.do(http.MethodPost, base+"/identity-providers", provider)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if b := rec.Body.String(); !strings.Contains(b, `"feature":"sso"`) || !strings.Contains(b, `"edition":"basic"`) {
		t.Fatalf("problem: %s", b)
	}
	expect(t, alice.do(http.MethodGet, base+"/identity-providers", ""), http.StatusOK, "")
	// Nothing configured: nothing to offer on the login page.
	if rec := a.do(nil, http.MethodGet, "/api/v1/auth/sso/providers", "", nil); strings.Contains(rec.Body.String(), `"id"`) {
		t.Fatalf("provider offered in Community: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"ora","address":"10.0.0.9","platform":"oracle"}`), http.StatusForbidden, "EDITION_REQUIRED")
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"web","address":"10.0.0.1","platform":"linux"}`), http.StatusCreated, "")
	expect(t, root.do(http.MethodPost, "/api/v1/audit-destinations", `{}`), http.StatusForbidden, "EDITION_REQUIRED")
	// Remote gateways: nothing to declare a connector or a relay with.
	expect(t, alice.do(http.MethodPost, base+"/connectors", `{"name":"site-lyon"}`), http.StatusForbidden, "EDITION_REQUIRED")
	expect(t, alice.do(http.MethodGet, base+"/connectors", ""), http.StatusOK, "")
	// One organization in Community.
	expect(t, root.do(http.MethodPost, "/api/v1/orgs", `{"slug":"beta","display_name":"Beta"}`), http.StatusForbidden, "EDITION_REQUIRED")
	// Local accounts still sign in.
	a.login("alice")

	// A Basic tier license (legacy "pro"): Basic opens, Standard does not.
	// The Community build still refuses single sign-on: it holds no
	// implementation of it, whatever the license opens (ADR-0098).
	a.srv.Features = testLicense(t, a, "pro-active", aliceUser.ID)
	rec = alice.do(http.MethodPost, base+"/identity-providers", provider)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), "This build is Community") {
		t.Fatalf("problem: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, base+"/identity-providers/"+uuid.NewString(), ""), http.StatusNotFound, "")
	rec = alice.do(http.MethodPost, base+"/relays", `{"name":"edge","address":"relay.example:2222","host_key":"SHA256:AAAA"}`)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), "This build is Community") {
		t.Fatalf("problem: %s", rec.Body)
	}
	// Oracle and SQL Server assets: the database gateway's protocols are
	// the Enterprise build's too.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"ora","address":"10.0.0.9","platform":"oracle"}`)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), "This build is Community") {
		t.Fatalf("problem: %s", rec.Body)
	}
	a.databaseProtocols()
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"ora","address":"10.0.0.9","platform":"oracle"}`), http.StatusCreated, "")
	rec = root.do(http.MethodPost, "/api/v1/orgs", `{"slug":"beta","display_name":"Beta"}`)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), `"edition":"standard"`) {
		t.Fatalf("problem: %s", rec.Body)
	}
}
func jsonField(t *testing.T, rec interface{ Bytes() []byte }, name string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	v, _ := m[name].(string)
	return v
}
