// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// TestAuditSummary covers the audit dashboard's figures: one line per day,
// the changes counted, the auditor's right, the bounds.
func TestAuditSummary(t *testing.T) {
	a := newTestAPI(t)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "olga", authz.RoleOrgOperator)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	alice, olga, audrey := a.login("alice"), a.login("olga"), a.login("audrey")
	base := "/api/v1/orgs/" + acme.ID.String()
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`), http.StatusCreated, "")

	type summary struct {
		Days []struct {
			Day          string `json:"day"`
			AdminChanges int    `json:"admin_changes"`
			Events       int    `json:"events"`
		} `json:"days"`
		Totals struct {
			AdminChanges int `json:"admin_changes"`
			Events       int `json:"events"`
		} `json:"totals"`
		TopUsers []struct{} `json:"top_users"`
	}
	got := decode[summary](t, audrey.do(http.MethodGet, base+"/audit-summary?days=3&tz=Europe/Zurich", ""))
	if len(got.Days) != 3 || got.Days[2].AdminChanges < 1 || got.Totals.AdminChanges != got.Days[2].AdminChanges ||
		got.Totals.Events < got.Totals.AdminChanges || got.TopUsers == nil {
		t.Errorf("summary: %+v", got)
	}
	expect(t, audrey.do(http.MethodGet, base+"/audit-summary?days=0", ""), http.StatusBadRequest, "")
	expect(t, audrey.do(http.MethodGet, base+"/audit-summary?tz=../etc/passwd", ""), http.StatusBadRequest, "")
	expect(t, olga.do(http.MethodGet, base+"/audit-summary", ""), http.StatusForbidden, "")
}
