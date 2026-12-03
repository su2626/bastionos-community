// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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

	svc, err := auth.New(ctx, db, auth.DefaultConfig(), log)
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

	// Lock and disable the account, then recover it with the command.
	for range 10 {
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
