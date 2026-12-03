// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/branding"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// memoryBranding stands in for the Enterprise build's store.
type memoryBranding struct {
	b    branding.Branding
	sets int
}

func (m *memoryBranding) Get(context.Context) (branding.Branding, error) { return m.b, nil }
func (m *memoryBranding) Set(_ context.Context, next branding.Branding, by audit.Actor) (branding.Branding, error) {
	now := time.Now()
	next.UpdatedAt, next.UpdatedBy = &now, by.Display
	m.b = next
	m.sets++
	return m.b, nil
}
func (m *memoryBranding) Reset(context.Context, audit.Actor) (branding.Branding, error) {
	m.b = branding.Branding{}
	return m.b, nil
}

// TestBranding: the branding is public to read, Enterprise Basic to change
// (ADR-0104); the Community build has none; once the license closes it, it
// stays shown and can only be reset.
func TestBranding(t *testing.T) {
	a := newTestAPI(t)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	rootUser := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	root, alice, watcher := a.login("root"), a.login("alice"), a.login("watcher")
	logo := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
	body := `{"product_name":"Acme Bastion","accent":"#1F6FEB","logo":"` + logo + `","banner_text":"PRODUCTION","banner_level":"critical"}`

	// Community build: BastionOS's own, nothing to change.
	rec := a.do(nil, http.MethodGet, "/api/v1/branding", "", nil)
	expect(t, rec, http.StatusOK, "")
	if strings.TrimSpace(rec.Body.String()) != `{"customized":false}` || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("community: %s %q", rec.Body, rec.Header().Get("Cache-Control"))
	}
	expect(t, root.do(http.MethodPut, "/api/v1/installation/branding", body), http.StatusForbidden, "EDITION_REQUIRED")
	expect(t, root.do(http.MethodDelete, "/api/v1/installation/branding", ""), http.StatusOK, "")

	// Enterprise build without a license: Community.
	mem := &memoryBranding{}
	a.srv.Branding = mem
	a.srv.Features = licensing.New(a.db)
	expect(t, root.do(http.MethodPut, "/api/v1/installation/branding", body), http.StatusForbidden, "EDITION_REQUIRED")

	// Basic opens it, for installation administrators only.
	a.srv.Features = testLicense(t, a, "pro-active", rootUser.ID)
	expect(t, alice.do(http.MethodPut, "/api/v1/installation/branding", body), http.StatusForbidden, "FORBIDDEN")
	expect(t, watcher.do(http.MethodPut, "/api/v1/installation/branding", body), http.StatusForbidden, "FORBIDDEN")
	expect(t, a.do(nil, http.MethodPut, "/api/v1/installation/branding", body, nil), http.StatusUnauthorized, "")
	expect(t, root.do(http.MethodPut, "/api/v1/installation/branding", `{"accent":"red"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	rec = root.do(http.MethodPut, "/api/v1/installation/branding", `{"banner_text":"PROD"}`)
	expect(t, rec, http.StatusBadRequest, "VALIDATION_FAILED")
	if !strings.Contains(rec.Body.String(), "banner_level") {
		t.Fatalf("field not named: %s", rec.Body)
	}
	rec = root.do(http.MethodPut, "/api/v1/installation/branding", body)
	expect(t, rec, http.StatusOK, "")
	if jsonField(t, rec.Body, "accent") != "#1f6feb" || mem.b.UpdatedBy != "root" {
		t.Fatalf("set: %s %+v", rec.Body, mem.b)
	}

	// Public, without its author.
	rec = a.do(nil, http.MethodGet, "/api/v1/branding", "", nil)
	expect(t, rec, http.StatusOK, "")
	for _, want := range []string{`"customized":true`, `"product_name":"Acme Bastion"`, `"banner":{"level":"critical","text":"PRODUCTION"}`, `"logo":"data:image/png;base64,`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("missing %s: %s", want, rec.Body)
		}
	}
	if strings.Contains(rec.Body.String(), "root") {
		t.Fatalf("author leaked: %s", rec.Body)
	}

	// The license closes it: still shown, no change, reset allowed.
	if _, err := a.srv.Features.(*licensing.Store).Remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, root.do(http.MethodPut, "/api/v1/installation/branding", body), http.StatusForbidden, "EDITION_REQUIRED")
	if mem.sets != 1 {
		t.Fatalf("sets: %d", mem.sets)
	}
	if !strings.Contains(a.do(nil, http.MethodGet, "/api/v1/branding", "", nil).Body.String(), "Acme Bastion") {
		t.Fatal("branding cut at the end of the license")
	}
	expect(t, alice.do(http.MethodDelete, "/api/v1/installation/branding", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, root.do(http.MethodDelete, "/api/v1/installation/branding", ""), http.StatusOK, "")
	if strings.TrimSpace(a.do(nil, http.MethodGet, "/api/v1/branding", "", nil).Body.String()) != `{"customized":false}` {
		t.Fatal("not reset")
	}
}
