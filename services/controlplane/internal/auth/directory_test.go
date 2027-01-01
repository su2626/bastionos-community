// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

type expiredTestRefusal struct{ testRefusal }

func (expiredTestRefusal) PasswordExpired() bool { return true }

// lastSignIn returns the reason and the method of the latest audit event of
// schema, and how many there are.
func (f *fixture) lastSignIn(t *testing.T, schema string) (reason, method string, n int) {
	t.Helper()
	if err := f.db.InOrg(t.Context(), store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT COALESCE(e->'data'->>'reason', ''), COALESCE(e->'data'->>'method', ''), count(*) OVER ()
			FROM (SELECT convert_from(envelope, 'UTF8')::jsonb AS e, seq FROM audit_events WHERE org_id = $1 AND schema = $2) x
			ORDER BY seq DESC LIMIT 1`, store.SystemOrgID, schema).Scan(&reason, &method, &n)
	}); err != nil {
		t.Fatal(err)
	}
	return reason, method, n
}

// The right password of a user who has to change it in the directory: they
// are told so, and it counts as no guess.
func TestPasswordExpiredInDirectory(t *testing.T) {
	f := newFixture(t)
	f.svc.External = func(context.Context, uuid.UUID, string) (bool, error) {
		return true, expiredTestRefusal{testRefusal{"password_expired_in_directory"}}
	}
	for range f.svc.cfg.BlockAfter + 2 {
		if _, err := f.login(t, "alice", "directory password"); !errors.Is(err, ErrPasswordExpired) || !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("login: %v", err)
		}
	}
	if reason, method, _ := f.lastSignIn(t, audit.LoginFailed); reason != "password_expired_in_directory" || method != "ldap" {
		t.Errorf("audited %q by %q", reason, method)
	}
	f.svc.Present = func(context.Context, uuid.UUID) (bool, error) {
		return true, expiredTestRefusal{testRefusal{"password_expired_in_directory"}}
	}
	if _, _, err := f.svc.LoginKey(t.Context(), f.alice, nil, client); !errors.Is(err, ErrPasswordExpired) {
		t.Errorf("key: %v", err)
	}
}

// The events of the second factor name what checked the first one.
func TestSecondFactorKeepsTheMethod(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	dan, err := f.iam.CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "dan", DisplayName: "Dan"})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.External = func(_ context.Context, user uuid.UUID, _ string) (bool, error) { return user == dan.ID, nil }
	f.svc.RemoteFactor = func(context.Context) (bool, error) { return true, nil }
	cookie, _, err := f.svc.Login(ctx, "dan", "directory password", client)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.svc.Authenticate(ctx, cookie)
	if err != nil || p.MFA != MFAVerify || p.Session.Method != "ldap" {
		t.Fatalf("partial session: %+v %v", p, err)
	}
	if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
		t.Fatal(err)
	}
	if reason, method, _ := f.lastSignIn(t, audit.LoginFailed); reason != "wrong_code" || method != "ldap" {
		t.Errorf("wrong code audited %q by %q", reason, method)
	}
	cookie, _, err = f.svc.CompleteMFA(ctx, p, client, FactorRADIUS, func(context.Context, pgx.Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, method, _ := f.lastSignIn(t, audit.LoginSucceeded); method != "ldap" {
		t.Errorf("sign-in audited by %q", method)
	}
	if p, err = f.svc.Authenticate(ctx, cookie); err != nil || p.Session.Method != "ldap" {
		t.Errorf("full session: %q %v", p.Session.Method, err)
	}
}

// Attempts refused without being checked leave one audit event per wait.
func TestBlockedAttemptsAreAuditedOnce(t *testing.T) {
	f := newFixture(t)
	for range f.svc.cfg.BlockAfter {
		if _, err := f.login(t, "alice", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	_, _, before := f.lastSignIn(t, audit.LoginFailed)
	for range 3 {
		if _, err := f.login(t, "alice", "wrong"); !errors.Is(err, ErrRateLimited) {
			t.Fatal(err)
		}
	}
	reason, method, after := f.lastSignIn(t, audit.LoginFailed)
	if reason != reasonBlocked || method != "local" || after != before+1 {
		t.Errorf("audited %q by %q, %d events more", reason, method, after-before)
	}
}
