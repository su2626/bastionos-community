// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// recordingVault keeps the last data written per path.
type recordingVault struct {
	mu   sync.Mutex
	data map[string]map[string]any
	n    map[string]int
}

func (v *recordingVault) Write(_ context.Context, path string, d map[string]any) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.data[path] = d
	v.n[path]++
	return v.n[path], nil
}
func (v *recordingVault) DestroyBefore(context.Context, string, int) error     { return nil }
func (v *recordingVault) DestroyVersions(context.Context, string, []int) error { return nil }
func (v *recordingVault) DestroyAll(_ context.Context, path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.data, path)
	return nil
}

func TestAccountSecretEndpoints(t *testing.T) {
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
	a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, audrey, bea, root := a.login("alice"), a.login("audrey"), a.login("bea"), a.login("root")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	secret := base + "/accounts/" + account.String() + "/secret"

	// Without OpenBao machine authentication, nothing is stored.
	expect(t, alice.do(http.MethodPut, secret, `{"password":"hunter2"}`), http.StatusServiceUnavailable, "SECRETS_UNAVAILABLE")

	v := &recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}
	a.srv.Vault = v
	expect(t, audrey.do(http.MethodPut, secret, `{"password":"hunter2"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodPut, "/api/v1/orgs/"+beta.ID.String()+"/accounts/"+account.String()+"/secret", `{"password":"hunter2"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, bea.do(http.MethodPut, secret, `{"password":"hunter2"}`), http.StatusNotFound, "NOT_FOUND")
	expect(t, alice.do(http.MethodPut, secret, `{}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPut, secret, `{"password":"x","extra":1}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPut, secret, `{"private_key":"nope"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	// Refusals never echo the submitted material.
	long := strings.Repeat("Z", 1025)
	for _, b := range []string{`{"password":"` + long + `"}`, `{"password":7}`, `{"password":"hunter9","extra":"hunter9"}`} {
		rec := alice.do(http.MethodPut, secret, b)
		expect(t, rec, http.StatusBadRequest, "")
		if strings.Contains(rec.Body.String(), "ZZZZ") || strings.Contains(rec.Body.String(), "hunter9") {
			t.Errorf("refusal echoes the secret: %s", rec.Body)
		}
	}

	expect(t, alice.do(http.MethodPut, secret, `{"password":"hunter2"}`), http.StatusNoContent, "")
	if got := v.data["orgs/"+acme.ID.String()+"/accounts/"+account.String()]["password"]; got != "hunter2" {
		t.Fatalf("vault holds %v", got)
	}
	// Installation administrators may too, like the rest of the inventory.
	expect(t, root.do(http.MethodPut, secret, `{"password":"hunter3"}`), http.StatusNoContent, "")

	// Reads show that a secret exists, never the secret.
	rec = audrey.do(http.MethodGet, base+"/accounts/"+account.String(), "")
	expect(t, rec, http.StatusOK, "")
	body := rec.Body.String()
	if !strings.Contains(body, `"has_secret":true`) || !strings.Contains(body, `"secret_updated_at":"`) || strings.Contains(body, "hunter") {
		t.Errorf("account %s", body)
	}
	expect(t, alice.do(http.MethodPatch, base+"/accounts/"+account.String(), `{"credential_type":"ssh_key"}`), http.StatusConflict, "ACCOUNT_HAS_SECRET")

	expect(t, audrey.do(http.MethodDelete, secret, ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodDelete, secret, ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, secret, ""), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/accounts/"+account.String(), "")
	if !strings.Contains(rec.Body.String(), `"has_secret":false`) || strings.Contains(rec.Body.String(), "secret_updated_at") {
		t.Errorf("after delete %s", rec.Body)
	}

	// The audit trail records both changes and no secret.
	rec = alice.do(http.MethodGet, base+"/audit-events?limit=100", "")
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), "hunter") || strings.Count(rec.Body.String(), `secret.set`) != 2 || strings.Count(rec.Body.String(), `secret.delete`) != 1 {
		t.Errorf("audit %s", rec.Body)
	}
}

func (v *recordingVault) Read(_ context.Context, path string, _ int) (map[string]any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.data[path], nil
}
