// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/api"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestReadPassword(t *testing.T) {
	if pw, err := readPassword("", strings.NewReader("s3cret pass phrase\r\nignored")); err != nil || pw != "s3cret pass phrase" {
		t.Errorf("stdin: %q %v", pw, err)
	}
	f := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(f, []byte("from a file only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pw, err := readPassword(f, strings.NewReader("not this")); err != nil || pw != "from a file only" {
		t.Errorf("file: %q %v", pw, err)
	}
	if _, err := readPassword("", strings.NewReader("\n")); err == nil {
		t.Error("empty password accepted")
	}
}

// TestAdminSetPassword drives the break-glass path end to end: create the
// first administrator, log in through the HTTP API, then recover a locked,
// disabled account.
func TestAdminSetPassword(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := app.CommandEnv{Logger: log}

	res, err := setPassword(ctx, db, env, "system", "Admin", "", "first admin password")
	if err != nil || res["created"] != true {
		t.Fatalf("create: %v %v", res, err)
	}
	if _, err := setPassword(ctx, db, env, "nope", "admin", "", "first admin password"); err == nil {
		t.Error("unknown organization accepted")
	}

	cfg := auth.DefaultConfig()
	cfg.FailureDelay = 0 // the failures below, without waiting
	cfg.AttemptsPerMinute = 100
	svc, err := auth.New(ctx, db, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	dir := iam.New(db)
	srv := &api.Server{Auth: svc, Directory: dir}
	mux := http.NewServeMux()
	if err := api.Mount(mux, srv, log); err != nil {
		t.Fatal(err)
	}
	login := func(pw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"`+pw+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec := login("first admin password")
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var info struct {
		CSRF          string `json:"csrf_token"`
		Organizations []struct{ Slug string }
	}
	// The first administrator also administers the installation's
	// organization, the one the console opens.
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || len(info.Organizations) != 2 {
		t.Fatalf("session info %s", rec.Body)
	}
	slugs := []string{info.Organizations[0].Slug, info.Organizations[1].Slug}
	if !slices.Contains(slugs, "system") || !slices.Contains(slugs, "main") {
		t.Fatalf("organizations of the first administrator: %v", slugs)
	}
	cookie := rec.Result().Cookies()[0]
	get := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	get.AddCookie(cookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}

	// Fail and disable the account, then recover it with the command.
	for range 30 {
		login("wrong password!!")
	}
	user, err := dir.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// The API refuses to disable the last administrator: simulate an
	// installation broken behind its back.
	if err := db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE users SET status = 'disabled', disabled_at = now() WHERE id = $1", user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, get)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("session of a disabled user: %d", rec.Code)
	}
	res, err = setPassword(ctx, db, env, "system", "admin", "", "recovered password")
	if err != nil || res["created"] != false {
		t.Fatalf("recover: %v %v", res, err)
	}
	if rec := login("recovered password"); rec.Code != http.StatusOK {
		t.Fatalf("login after recovery: %d %s", rec.Code, rec.Body)
	}
	if rec := login("first admin password"); rec.Code != http.StatusUnauthorized {
		t.Errorf("old password still works: %d", rec.Code)
	}
	if _, err := setPassword(ctx, db, env, "system", "admin", "", "short"); !errors.Is(err, auth.ErrPasswordTooShort) {
		t.Errorf("policy: %v", err)
	}
}

// adminOrganizations is the slugs of the organizations username is a member
// of, with whether they hold org_admin in each.
func adminOrganizations(t *testing.T, db *store.DB, dir *iam.Store, username string) map[string]bool {
	t.Helper()
	ctx := t.Context()
	user, err := dir.GetUserByUsername(ctx, username)
	if err != nil {
		t.Fatal(err)
	}
	orgs, _, err := dir.ListOrganizations(ctx, iam.Page{Limit: 100}, "")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, o := range orgs {
		var member, admin bool
		if err := db.InOrg(ctx, o.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2),
				EXISTS (SELECT 1 FROM role_bindings WHERE org_id = $1 AND user_id = $2 AND role = 'org_admin')`,
				o.ID, user.ID).Scan(&member, &admin)
		}); err != nil {
			t.Fatal(err)
		}
		if member || admin {
			out[o.Slug] = admin
		}
	}
	return out
}

// The first administrator is only given the organization of a fresh
// installation, as in migration 0087: never another organization standing
// in for `main`, never an organization already in use.
func TestAdminSetPasswordInstallationOrganization(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := app.CommandEnv{Logger: log}
	systemOnly := map[string]bool{"system": true}

	t.Run("fresh installation", func(t *testing.T) {
		db := storetest.Migrated(t)
		dir := iam.New(db)
		if _, err := setPassword(t.Context(), db, env, "system", "admin", "", "first admin password"); err != nil {
			t.Fatal(err)
		}
		if got := adminOrganizations(t, db, dir, "admin"); !maps.Equal(got, map[string]bool{"system": true, "main": true}) {
			t.Errorf("organizations: %v", got)
		}
		// `main` now has a member: a second break-glass account stays in
		// the system organization.
		if _, err := setPassword(t.Context(), db, env, "system", "second", "", "second admin password"); err != nil {
			t.Fatal(err)
		}
		if got := adminOrganizations(t, db, dir, "second"); !maps.Equal(got, systemOnly) {
			t.Errorf("organizations of a later account: %v", got)
		}
	})

	t.Run("main disabled", func(t *testing.T) {
		db := storetest.Migrated(t)
		ctx := t.Context()
		dir := iam.New(db)
		main, err := dir.GetOrganizationBySlug(ctx, "main")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dir.CreateOrganization(ctx, "customer", "Customer"); err != nil {
			t.Fatal(err)
		}
		disabled := iam.StatusDisabled
		if _, err := dir.UpdateOrganization(ctx, main.ID, iam.OrganizationUpdate{Status: &disabled}); err != nil {
			t.Fatal(err)
		}
		if _, err := setPassword(ctx, db, env, "system", "admin", "", "first admin password"); err != nil {
			t.Fatal(err)
		}
		if got := adminOrganizations(t, db, dir, "admin"); !maps.Equal(got, systemOnly) {
			t.Errorf("organizations: %v", got)
		}
	})

	t.Run("two organizations", func(t *testing.T) {
		db := storetest.Migrated(t)
		ctx := t.Context()
		dir := iam.New(db)
		if _, err := dir.CreateOrganization(ctx, "customer", "Customer"); err != nil {
			t.Fatal(err)
		}
		if _, err := setPassword(ctx, db, env, "system", "admin", "", "first admin password"); err != nil {
			t.Fatal(err)
		}
		if got := adminOrganizations(t, db, dir, "admin"); !maps.Equal(got, systemOnly) {
			t.Errorf("organizations: %v", got)
		}
	})

	t.Run("main already populated", func(t *testing.T) {
		db := storetest.Migrated(t)
		ctx := t.Context()
		dir := iam.New(db)
		main, err := dir.GetOrganizationBySlug(ctx, "main")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dir.CreateMember(ctx, main.ID, iam.UserCreate{Username: "alice", DisplayName: "Alice"}); err != nil {
			t.Fatal(err)
		}
		if _, err := setPassword(ctx, db, env, "system", "admin", "", "first admin password"); err != nil {
			t.Fatal(err)
		}
		if got := adminOrganizations(t, db, dir, "admin"); !maps.Equal(got, systemOnly) {
			t.Errorf("organizations: %v", got)
		}
	})
}

// The break-glass usage must print the name the binary was actually invoked
// under, so an operator can copy it as is. The container images install every
// service as "service"; a local Makefile build names it "controlplane".
func TestAdminUsageProgramName(t *testing.T) {
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })

	// In a deployment container the binary is "service".
	os.Args = []string{"/usr/local/bin/service", "admin"}
	usage := adminUsage()
	if !strings.Contains(usage, "service admin panic lift --reason TEXT") {
		t.Errorf("usage should name the invoked binary:\n%s", usage)
	}
	if strings.Contains(usage, "controlplane admin") {
		t.Errorf("usage still hard-codes controlplane:\n%s", usage)
	}

	// A local build invoked by its service name.
	os.Args = []string{"controlplane", "admin"}
	if usage := adminUsage(); !strings.Contains(usage, "controlplane admin panic status") {
		t.Errorf("usage should follow the invoked name:\n%s", usage)
	}

	// A degenerate argv falls back to a runnable name, never empty.
	for _, argv := range [][]string{{}, {""}, {"."}, {"/"}} {
		os.Args = argv
		if usage := adminUsage(); !strings.Contains(usage, "service admin panic status") {
			t.Errorf("argv %q should fall back to service:\n%s", argv, usage)
		}
	}
}
