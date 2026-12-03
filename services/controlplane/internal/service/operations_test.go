// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestOperationsModuleAPI covers what Operations & HA reads of the core
// (ADR-0080): the installation's state, for the system organization only,
// as names, statuses, counts and times.
func TestOperationsModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	a.remoteGateways()
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	alice := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/connectors", `{"name":"site-lyon"}`)
	expect(t, rec, http.StatusCreated, "")
	connector := decode[struct {
		Connector struct{ ID uuid.UUID } `json:"connector"`
	}](t, rec).Connector.ID
	rec = alice.do(http.MethodPost, base+"/relays", `{"name":"paris","address":"relay.example.com:7443","host_key":"SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"}`)
	expect(t, rec, http.StatusCreated, "")
	relay := decodeID(t, rec.Body.String())
	seen := time.Now().UTC().Truncate(time.Second)
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO relay_links (org_id, relay_id, instance, seen_at) VALUES ($1, $2, 'entry-1', $3), ($1, $2, 'entry-2', $3), ($1, $2, 'entry-lost', $4)`,
			acme.ID, relay, seen, seen.Add(-time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	handler := func(lic entitledModules) *http.ServeMux {
		mux := http.NewServeMux()
		(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Authz: a.authz, Roles: a.authz, Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") },
			Version: "1.2.3",
			Health: func(context.Context) (string, map[string]string, bool) {
				return "degraded", map[string]string{"database": "ok", "openbao": "failed"}, true
			},
			LicenseState: func(context.Context) (moduleapi.LicenseSummary, error) {
				return moduleapi.LicenseSummary{Status: "valid", Edition: "enterprise", SeatsUsed: 3, SeatsTotal: 50}, nil
			}}).Register(mux)
		return mux
	}
	mux := handler(entitledModules{"operations-ha": true})
	ops := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/operations-ha", org: store.SystemOrgID}
	inAcme := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/operations-ha", org: acme.ID}
	other := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/compliance-center", org: store.SystemOrgID}

	// Only Operations & HA, only for the installation.
	expect(t, other.do(http.MethodGet, "/operations/state", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, inAcme.do(http.MethodGet, "/operations/state", ""), http.StatusNotFound, "NOT_FOUND")
	notEntitled := &moduleClient{t: t, mux: handler(entitledModules{}), peer: ops.peer, org: store.SystemOrgID}
	expect(t, notEntitled.do(http.MethodGet, "/operations/state", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")

	rec = ops.do(http.MethodGet, "/operations/state", "")
	expect(t, rec, http.StatusOK, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the state may be cached")
	}
	st := decode[moduleapi.OperationsState](t, rec)
	if st.ControlPlane.Version != "1.2.3" || st.ControlPlane.Status != "degraded" || st.ControlPlane.Checks["openbao"] != "failed" ||
		st.ControlPlane.Instance == "" {
		t.Fatalf("control plane: %+v", st.ControlPlane)
	}
	if st.License == nil || st.License.Edition != "enterprise" || st.License.SeatsTotal != 50 {
		t.Fatalf("license: %+v", st.License)
	}
	if st.Freeze != nil || len(st.Gateways) != 0 || len(st.AuditDestinations) != 0 {
		t.Fatalf("state: %+v", st)
	}
	var org *moduleapi.OrgOperations
	for i := range st.Organizations {
		if st.Organizations[i].ID == acme.ID {
			org = &st.Organizations[i]
		}
	}
	if org == nil || org.Slug != "acme" || org.Name != "Acme" || org.Freezes != 0 || org.CheckpointAt != nil {
		t.Fatalf("organizations: %+v", st.Organizations)
	}
	if len(org.Connectors) != 1 || org.Connectors[0].ID != connector || org.Connectors[0].Name != "site-lyon" || org.Connectors[0].SeenAt != nil {
		t.Fatalf("connectors: %+v", org.Connectors)
	}
	if len(org.Relays) != 1 || org.Relays[0].ID != relay || org.Relays[0].Links != 2 || org.Relays[0].SeenAt == nil ||
		!org.Relays[0].SeenAt.Equal(seen) {
		t.Fatalf("relays: %+v", org.Relays)
	}
	// A link counts while its entry reports (the lost one does not). Names
	// and statuses: the relay's address is not given.
	if strings.Contains(rec.Body.String(), "relay.example.com") {
		t.Fatalf("the state gives an address: %s", rec.Body)
	}
}

// TestOperationsOperations (ADR-0080): the console's Operations & HA
// operations are the installation's, forwarded with the caller in the
// system organization; starting a drill and taking a bundle need the
// module entitled, reading and ending a drill do not. (The download's
// digest is the evidence pack's, covered by TestComplianceOperations.)
func TestOperationsOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "audrey", authz.RoleOrgAuditor)
	a.user(store.SystemOrgID, "sam", authz.RoleOrgOperator)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rootC, audreyC, samC, aliceC := a.login("root"), a.login("audrey"), a.login("sam"), a.login("alice")
	fake := newFakeModule(t)
	a.srv.Modules = fake.modules
	// This license does not entitle Operations & HA.
	a.srv.License = testLicense(t, a, "pro-active", root.ID)
	module := "/module/v1/orgs/" + store.SystemOrgID.String() + "/operations"
	base := "/api/v1/system/operations"
	drill := `{"scenario":"gateway_loss","objective_seconds":300}`

	// An organization's administrator, or a system member without the
	// permission, reaches nothing.
	expect(t, aliceC.do(http.MethodGet, base+"/overview", ""), http.StatusNotFound, "")
	expect(t, samC.do(http.MethodGet, base+"/overview", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, audreyC.do(http.MethodPost, base+"/drills", drill), http.StatusForbidden, "FORBIDDEN")
	expect(t, audreyC.do(http.MethodGet, base+"/diagnostics", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, rootC.do(http.MethodPost, base+"/drills", `{"scenario":"fire","objective_seconds":300}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, rootC.do(http.MethodPost, base+"/drills", `{"scenario":"restore","objective_seconds":10}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, rootC.do(http.MethodGet, base+"/incidents?kind=meteor", ""), http.StatusBadRequest, "VALIDATION_FAILED")
	if fake.calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}

	fake.set(http.StatusOK, "application/json", `{"items":[]}`)
	expect(t, audreyC.do(http.MethodGet, base+"/overview", ""), http.StatusOK, "")
	r, _ := fake.last()
	if r.URL.Path != module+"/overview" || r.Header.Get(modules.HeaderPermissions) != "installation:operations:read" ||
		r.Header.Get(modules.HeaderOrg) != store.SystemOrgID.String() {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	expect(t, audreyC.do(http.MethodGet, base+"/incidents?status=open&kind=gateway_silent&limit=5", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/incidents" || r.URL.Query().Get("status") != "open" ||
		r.URL.Query().Get("kind") != "gateway_silent" || r.URL.Query().Get("limit") != "5" {
		t.Fatalf("forwarded: %s", r.URL)
	}
	id := uuid.NewString()
	expect(t, rootC.do(http.MethodGet, base+"/drills?limit=10", ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/drills" ||
		r.Header.Get(modules.HeaderPermissions) != "installation:operations:read,installation:operations:manage" {
		t.Fatalf("forwarded: %s %v", r.URL, r.Header)
	}
	expect(t, audreyC.do(http.MethodGet, base+"/drills/"+id, ""), http.StatusOK, "")
	if r, _ = fake.last(); r.URL.Path != module+"/drills/"+id {
		t.Fatalf("forwarded: %s", r.URL)
	}

	// Not entitled: no drill starts and no bundle is taken, but a drill ends.
	calls := fake.calls()
	expect(t, rootC.do(http.MethodPost, base+"/drills", drill), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, rootC.do(http.MethodGet, base+"/diagnostics", ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
	if fake.calls() != calls {
		t.Fatal("an operation not entitled reached the module")
	}
	expect(t, audreyC.do(http.MethodPost, base+"/drills/"+id+"/end", `{"recovered":true}`), http.StatusForbidden, "FORBIDDEN")
	fake.set(http.StatusOK, "application/json", `{}`)
	expect(t, rootC.do(http.MethodPost, base+"/drills/"+id+"/end", `{"recovered":true,"note":"back in 4 min"}`), http.StatusOK, "")
	r, body := fake.last()
	if r.Method != http.MethodPost || r.URL.Path != module+"/drills/"+id+"/end" || !strings.Contains(body, `"recovered":true`) {
		t.Fatalf("forwarded: %s %s %s", r.Method, r.URL, body)
	}

}
