// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

type plainSeal struct{}

func (plainSeal) Encrypt(_ context.Context, p []byte) (string, error) { return "x:" + string(p), nil }
func (plainSeal) Decrypt(_ context.Context, c string) ([]byte, error) {
	return []byte(strings.TrimPrefix(c, "x:")), nil
}

// A license that stops opening RADIUS never lets a password alone in: the
// second factor stays asked, the settings are read-only, and turning it
// off is the only change made (ADR-0102).
func TestRadiusWhenTheLicenseCloses(t *testing.T) {
	a := newTestAPI(t)
	a.srv.RADIUS = radius.New(a.db, plainSeal{})
	// The Enterprise build's client; nil in the Community build.
	a.srv.RADIUS.Send = func(context.Context, radius.Config, string, string) error { return nil }
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	root := a.login("root")
	const path = "/api/v1/installation/radius"
	secret := strings.Repeat("s", 16) // test value, built so that no scanner takes it for a key
	on := `{"enabled":true,"servers":["radius1.corp.example"],"secret":"` + secret + `","nas_identifier":"bastionos","timeout_seconds":5,"user_attribute":"username"}`
	expect(t, root.do(http.MethodPut, path, on), http.StatusOK, "")

	a.srv.Features = licensing.New(a.db) // Community
	a.srv.RADIUS.Send = nil
	rec := root.do(http.MethodPut, path, on)
	expect(t, rec, http.StatusForbidden, "EDITION_REQUIRED")
	if !strings.Contains(rec.Body.String(), `"feature":"radius"`) {
		t.Fatalf("problem: %s", rec.Body)
	}
	if on, err := a.srv.RADIUS.Active(t.Context()); err != nil || !on {
		t.Fatalf("license closed: active %v, %v", on, err)
	}
	// Every code is refused meanwhile, never let through.
	if err := a.srv.RADIUS.Check(t.Context(), a.user(store.SystemOrgID, "bob", ""), "123456"); err == nil {
		t.Fatal("code accepted without a RADIUS client")
	}
	// Turning off works; nothing else changes.
	off := `{"enabled":false,"servers":["other.corp.example"],"nas_identifier":"changed","timeout_seconds":9,"user_attribute":"email"}`
	expect(t, root.do(http.MethodPut, path, off), http.StatusOK, "")
	st, err := a.srv.RADIUS.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.Enabled || len(st.Servers) != 1 || st.Servers[0] != "radius1.corp.example:1812" || st.NASIdentifier != "bastionos" || st.UserAttribute != "username" {
		t.Fatalf("settings after turning off: %+v", st)
	}
}
