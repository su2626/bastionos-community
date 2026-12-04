// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/libs/go/platform/relaylink"
	"github.com/su2626/bastionos/services/controlplane/internal/ext"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// TestEnterpriseBuildInPlace: the same database goes from the Community
// build to an Enterprise build and back (ADR-0098 §6). The Enterprise
// migrations land in their own ledger, the build's Setup runs before the
// API is mounted, and a Community binary on the upgraded database stays
// ready: nothing is dropped.
func TestEnterpriseBuildInPlace(t *testing.T) {
	_, owner := storetest.MigratedOwner(t)
	u, _ := url.Parse(owner.Config().ConnString())
	pw, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	env := map[string]string{"BASTION_DATABASE_URL": u.String(), "BASTION_DATABASE_ALLOW_PLAINTEXT": "true",
		"BASTION_MFA_REQUIRE_USERS": "false", "BASTION_MFA_REQUIRE_ADMINS": "false"}
	if pw != "" {
		f := filepath.Join(t.TempDir(), "pw")
		if err := os.WriteFile(f, []byte(pw), 0o600); err != nil {
			t.Fatal(err)
		}
		env["BASTION_DATABASE_PASSWORD_FILE"] = f
	}
	cfg := func() *config.Loader {
		return config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	migrations := fstest.MapFS{"0001_enterprise_marker.sql": {Data: []byte("CREATE TABLE enterprise_marker (id int)")}}
	setupRan := false
	x := ext.Extensions{Build: ext.BuildEnterprise, Migrations: migrations, Setup: func(h ext.Host) error {
		setupRan = h.DB != nil && h.Server != nil && h.Server.Features != nil
		h.Mux.HandleFunc("GET /api/v1/enterprise/ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		return nil
	}}
	ready := func(x ext.Extensions) (bool, *app.App) {
		t.Helper()
		c := cfg()
		a := app.New(Name, c, config.LoadBase(c), discard)
		if err := SetupWith(x)(a); err != nil {
			t.Fatal(err)
		}
		_, ok := a.Health.Evaluate(t.Context())
		return ok, a
	}
	migrate := func(x ext.Extensions, args ...string) map[string]any {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := MigrateCommandWith(x)
		if code := cmd.Run(t.Context(), app.CommandEnv{Logger: discard, Config: cfg(), Stdout: &out, Stderr: &errOut}, args); code != 0 {
			t.Fatalf("migrate %v: %d %s", args, code, errOut.String())
		}
		var m map[string]any
		if err := json.Unmarshal(out.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// The Enterprise binary is not ready until its migrations ran.
	if ok, _ := ready(x); ok {
		t.Fatal("enterprise build ready before its migrations")
	}
	if st := migrate(x, "--status"); st["current"] != false || st["enterprise_database_version"] != 0.0 {
		t.Fatalf("status before: %v", st)
	}
	if res := migrate(x); res["enterprise"] == nil {
		t.Fatalf("migrate: %v", res)
	}
	if st := migrate(x, "--status"); st["current"] != true {
		t.Fatalf("status after: %v", st)
	}
	ok, a := ready(x)
	if !ok || !setupRan {
		t.Fatalf("enterprise build: ready %v, setup %v", ok, setupRan)
	}
	rec := httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/enterprise/ping", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("enterprise route: %d", rec.Code)
	}

	// Through an access relay, the build's route is refused like every
	// handler outside the API's closed list (ADR-0043), and so are the
	// platform's own endpoints.
	for _, path := range []string{"/api/v1/enterprise/ping", "/healthz", "/version"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(relaylink.EntryHeader, "0b0e0c7e-5d0a-4d5e-9d53-1f0a3c1b2a11")
		rec = httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s through a relay: %d", path, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz from inside: %d", rec.Code)
	}

	// Back to Community: ready, the Enterprise route is gone, its table kept.
	ok, a = ready(ext.Extensions{})
	if !ok {
		t.Fatal("community build on an upgraded database must stay ready")
	}
	rec = httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/enterprise/ping", nil))
	if rec.Code == http.StatusNoContent {
		t.Fatal("community build serves an enterprise route")
	}
	if st := migrate(ext.Extensions{}, "--status"); st["current"] != true || st["enterprise_database_version"] != nil {
		t.Fatalf("community status: %v", st)
	}
	var kept bool
	if err := owner.QueryRow(t.Context(), "SELECT to_regclass('enterprise_marker') IS NOT NULL").Scan(&kept); err != nil || !kept {
		t.Fatalf("enterprise table dropped: %v %v", kept, err)
	}
}
