// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
)

type memSecrets struct{ m map[string]map[string]any }

func (s *memSecrets) Write(_ context.Context, path string, data map[string]any) (int, error) {
	s.m[path] = maps.Clone(data)
	return 1, nil
}

func (s *memSecrets) Read(_ context.Context, path string, _ int) (map[string]any, error) {
	d, ok := s.m[path]
	if !ok {
		return nil, errors.New("openbao read: 404")
	}
	return d, nil
}

func (s *memSecrets) DestroyAll(_ context.Context, path string) error {
	delete(s.m, path)
	return nil
}

// TestModuleAPINotifications (premium ADR-0010): Access Workflow reads the
// members of users and groups with their e-mail, keeps secrets under its
// own path of the organization, and reads the console's address; no other
// module does.
func TestModuleAPINotifications(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	carol, err := a.iam.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "carol", DisplayName: "Carol", Email: "carol@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dave, err := a.iam.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "dave", DisplayName: "Dave", Email: "dave@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	erin := a.user(acme.ID, "erin", "")
	aliceC := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceC.do(http.MethodPost, base+"/groups", `{"name":"leads"}`)
	expect(t, rec, http.StatusCreated, "")
	leads := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPut, base+"/groups/"+leads.String()+"/members/"+dave.ID.String(), "")
	if rec.Code >= 300 {
		t.Fatalf("group member: %d %s", rec.Code, rec.Body)
	}

	kv := &memSecrets{m: map[string]map[string]any{}}
	mux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Secrets: kv, PublicURL: "https://bastion.example.com",
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mux)
	aw := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/access-workflow", org: acme.ID}
	sa := &moduleClient{t: t, mux: mux, peer: "spiffe://bastionos/module/secrets-autopilot", org: acme.ID}

	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/members/resolve", `{"users":[],"groups":[]}`},
		{http.MethodGet, "/secrets/x", ""},
		{http.MethodGet, "/console", ""},
	} {
		expect(t, sa.do(c.method, c.path, c.body), http.StatusForbidden, "FORBIDDEN")
	}

	// Members: named users and the members of groups, with their e-mail.
	rec = aw.do(http.MethodPost, "/members/resolve", `{"users":["`+carol.ID.String()+`","`+erin.ID.String()+`"],"groups":["`+leads.String()+`"]}`)
	expect(t, rec, http.StatusOK, "")
	var got struct{ Items []moduleapi.Member }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Items) != 3 || got.Items[0].Email != "carol@example.com" ||
		got.Items[1].Email != "dave@example.com" || got.Items[2].Email != "" {
		t.Fatalf("members: %s", rec.Body)
	}
	rec = aw.do(http.MethodGet, "/users/"+carol.ID.String(), "")
	if !strings.Contains(rec.Body.String(), `"email":"carol@example.com"`) {
		t.Fatalf("user: %s", rec.Body)
	}

	// Secrets: under the organization and the module, bounded.
	expect(t, aw.do(http.MethodPut, "/secrets/Bad_Name", `{"data":{"url":"x"}}`), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, aw.do(http.MethodPut, "/secrets/ch-1", `{"data":{}}`), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, aw.do(http.MethodPut, "/secrets/ch-1", `{"data":{"url":"`+strings.Repeat("x", 9000)+`"}}`), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, aw.do(http.MethodPut, "/secrets/ch-1", `{"data":{"url":"https://hooks.slack.com/s"}}`), http.StatusNoContent, "")
	if _, ok := kv.m["orgs/"+acme.ID.String()+"/modules/access-workflow/ch-1"]; !ok {
		t.Fatalf("path: %v", kv.m)
	}
	rec = aw.do(http.MethodGet, "/secrets/ch-1", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"url":"https://hooks.slack.com/s"`) {
		t.Fatalf("secret: %s", rec.Body)
	}
	expect(t, aw.do(http.MethodDelete, "/secrets/ch-1", ""), http.StatusNoContent, "")
	expect(t, aw.do(http.MethodGet, "/secrets/ch-1", ""), http.StatusNotFound, "NOT_FOUND")

	// The console's address.
	rec = aw.do(http.MethodGet, "/console", "")
	if !strings.Contains(rec.Body.String(), `"public_url":"https://bastion.example.com"`) {
		t.Fatalf("console: %s", rec.Body)
	}

	// Without OpenBao, no secret.
	mux = http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mux)
	aw.mux = mux
	expect(t, aw.do(http.MethodPut, "/secrets/ch-1", `{"data":{"url":"x"}}`), http.StatusServiceUnavailable, "VAULT_UNAVAILABLE")
}
