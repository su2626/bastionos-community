// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestSessionWatermarkSetting covers the organization's watermark setting
// (ADR-0071): on by default, seen by members, changed by its administrators
// only, audited.
func TestSessionWatermarkSetting(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", "")
	alice, bob := a.login("alice"), a.login("bob")
	org := "/api/v1/orgs/" + acme.ID.String()
	type orgJSON struct {
		SessionWatermark bool `json:"session_watermark"`
	}
	sessionOrgs := func(s *session) []orgJSON {
		t.Helper()
		rec := s.do(http.MethodGet, "/api/v1/auth/session", "")
		expect(t, rec, http.StatusOK, "")
		return decode[struct {
			Organizations []orgJSON `json:"organizations"`
		}](t, rec).Organizations
	}
	if got := sessionOrgs(bob); len(got) != 1 || !got[0].SessionWatermark {
		t.Fatalf("default: %+v", got)
	}
	expect(t, bob.do(http.MethodPatch, org, `{"session_watermark":false}`), http.StatusForbidden, "")
	rec := alice.do(http.MethodPatch, org, `{"session_watermark":false}`)
	expect(t, rec, http.StatusOK, "")
	if decode[orgJSON](t, rec).SessionWatermark {
		t.Fatal("watermark still on")
	}
	if got := sessionOrgs(bob); got[0].SessionWatermark {
		t.Fatalf("member sees: %+v", got)
	}
	recs, _, err := audit.List(ctx, a.db, store.SystemOrgID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range recs {
		found = found || strings.Contains(string(r.Envelope), `"session_watermark":false`)
	}
	if !found {
		t.Fatal("change not audited")
	}
}
