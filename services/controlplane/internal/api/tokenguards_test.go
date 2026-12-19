// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

func TestNamesSubject(t *testing.T) {
	me, other := uuid.New(), uuid.New()
	mine, theirs := uuid.New(), uuid.New()
	for _, c := range []struct {
		name          string
		users, groups []uuid.UUID
		want          bool
	}{
		{"nobody", nil, nil, false},
		{"another user", []uuid.UUID{other}, nil, false},
		{"the user", []uuid.UUID{other, me}, nil, true},
		{"another group", nil, []uuid.UUID{theirs}, false},
		{"a group of the user", nil, []uuid.UUID{theirs, mine}, true},
	} {
		if got := namesSubject(c.users, c.groups, me, []uuid.UUID{mine}); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// A token never writes a policy that names its own user; a console
// session, which carries no scope, is not concerned.
func TestTokenOwnAccess(t *testing.T) {
	me, other := uuid.New(), uuid.New()
	s := &Server{}
	token := authz.WithTokenScope(context.Background(), authz.TokenScope{User: me, Permissions: []authz.Permission{authz.PoliciesWrite}})
	for _, c := range []struct {
		name  string
		ctx   context.Context
		users []uuid.UUID
		want  bool
	}{
		{"token, itself", token, []uuid.UUID{other, me}, true},
		{"token, someone else", token, []uuid.UUID{other}, false},
		{"session, itself", context.Background(), []uuid.UUID{me}, false},
	} {
		got, err := s.tokenOwnAccess(c.ctx, uuid.New(), c.users, nil)
		if err != nil || got != c.want {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
	}
}

func TestTokenReplacesSecret(t *testing.T) {
	token := authz.WithTokenScope(context.Background(), authz.TokenScope{User: uuid.New(), All: true})
	if !tokenReplacesSecret(token, true) {
		t.Error("a token replaces a secret")
	}
	if tokenReplacesSecret(token, false) {
		t.Error("a token cannot store a first secret")
	}
	if tokenReplacesSecret(context.Background(), true) {
		t.Error("a console session cannot replace a secret")
	}
	if p := consoleOnly(replaceSecretDetail); p.Status != http.StatusForbidden || p.Code != "BROWSER_SESSION_REQUIRED" {
		t.Errorf("problem %d %s", p.Status, p.Code)
	}
}

// Removing a secret would make the next one a first secret: it is closed
// to tokens in the contract, as rotation runs are.
func TestSecretRemovalIsBrowserOnly(t *testing.T) {
	spec, err := apigen.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/orgs/{orgId}/accounts/{accountId}/secret", "/orgs/{orgId}/account-templates/{templateId}/secret"} {
		item := spec.Paths.Find(path)
		if item == nil || item.Delete == nil || item.Put == nil {
			t.Fatalf("%s: not in the contract", path)
		}
		if !browserOnly(item.Delete) {
			t.Errorf("DELETE %s is open to API tokens", path)
		}
		if browserOnly(item.Put) {
			t.Errorf("PUT %s is closed to API tokens: a first secret could not be stored", path)
		}
	}
}
