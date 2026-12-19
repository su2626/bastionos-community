// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
)

// TestAccountSecretsExportAsksTheSecondFactor covers ADR-0132's export:
// each one asks for a current code of the authenticator app, used once.
func TestAccountSecretsExportAsksTheSecondFactor(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	clock := &totpClock{now: time.Now().UTC()}
	a.srv.MFA = mfa.New(a.db, &fakeTransit{})
	a.srv.MFA.SetNow(clock.get)
	a.srv.Vault = &recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}

	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	alice, audrey := a.login("alice"), a.login("audrey")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	account := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPut, base+"/accounts/"+account.String()+"/secret", `{"password":"hunter2"}`), http.StatusNoContent, "")

	export := base + "/account-exports"
	body := func(code string) string { return `{"passphrase":"correct horse battery","code":"` + code + `"}` }

	// The permission first, then the second factor.
	expect(t, audrey.do(http.MethodPost, export, body("123456")), http.StatusForbidden, "FORBIDDEN")
	// Without an authenticator app, no export.
	expect(t, alice.do(http.MethodPost, export, body("123456")), http.StatusForbidden, "MFA_REQUIRED")
	// The code is required.
	expect(t, alice.do(http.MethodPost, export, `{"passphrase":"correct horse battery"}`), http.StatusBadRequest, "")

	secret := clock.enrol(t, alice)
	expect(t, alice.do(http.MethodPost, export, body("000000")), http.StatusUnauthorized, "INVALID_CODE")
	code := clock.code(t, secret)
	rec = alice.do(http.MethodPost, export, body(code))
	expect(t, rec, http.StatusOK, "")
	if rec.Body.Len() == 0 || strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("export of %d bytes, in clear: %v", rec.Body.Len(), strings.Contains(rec.Body.String(), "hunter2"))
	}
	// A code confirms one export only.
	expect(t, alice.do(http.MethodPost, export, body(code)), http.StatusUnauthorized, "INVALID_CODE")
	// A refused passphrase does not spend the code.
	next := clock.code(t, secret)
	expect(t, alice.do(http.MethodPost, export, `{"passphrase":"short","code":"`+next+`"}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPost, export, body(next)), http.StatusOK, "")

	// The audit names the second factor.
	var method string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT convert_from(envelope, 'UTF8')::jsonb->'data'->>'second_factor' FROM audit_events
			WHERE org_id = $1 AND convert_from(envelope, 'UTF8')::jsonb->'data'->>'action' = 'secrets.export' ORDER BY seq DESC LIMIT 1`,
			acme.ID).Scan(&method)
	}); err != nil {
		t.Fatal(err)
	}
	if method != "totp" {
		t.Errorf("second factor audited %q", method)
	}
}
