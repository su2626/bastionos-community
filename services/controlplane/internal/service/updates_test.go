// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	storepkg "github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/updates"
)

// TestUpdateCheckEndpoint covers GET /system/updates (ADR-0107): those who
// read the license see what the background check found; the others are
// refused; without a checker the answer is disabled.
func TestUpdateCheckEndpoint(t *testing.T) {
	a := newTestAPI(t)
	a.user(storepkg.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(storepkg.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rs, alice := a.login("root"), a.login("alice")

	var got struct {
		Status, Current, Latest string
		CheckedAt               string `json:"checked_at"`
	}
	read := func() {
		t.Helper()
		rec := rs.do(http.MethodGet, "/api/v1/system/updates", "")
		expect(t, rec, http.StatusOK, "")
		got.Latest, got.CheckedAt = "", ""
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if got.Status != "disabled" {
		t.Fatalf("without a checker: %+v", got)
	}
	expect(t, alice.do(http.MethodGet, "/api/v1/system/updates", ""), http.StatusForbidden, "FORBIDDEN")

	doc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("#!/usr/bin/env bash\nBASTION_LATEST=1.2.0\n"))
	}))
	defer doc.Close()
	c := updates.New("1.1.0", doc.URL, true)
	c.Client = doc.Client()
	a.srv.Updates = c
	read()
	if got.Status != "pending" || got.Current != "1.1.0" || got.Latest != "" {
		t.Fatalf("before a check: %+v", got)
	}
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	read()
	if got.Status != "available" || got.Latest != "1.2.0" || got.CheckedAt == "" {
		t.Fatalf("after a check: %+v", got)
	}
}
