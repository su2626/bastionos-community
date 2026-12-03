// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
)

// fakeRemote accepts code for every user, unless err is set.
type fakeRemote struct {
	on    bool
	code  string
	err   error
	asked int
}

func (r *fakeRemote) Active(context.Context) (bool, error) { return r.on, nil }

func (r *fakeRemote) Check(_ context.Context, _ iam.User, code string) error {
	r.asked++
	if r.err != nil {
		return r.err
	}
	if code != r.code {
		return radius.ErrRejected
	}
	return nil
}

func TestPrepareCodeWithRADIUS(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	bob := f.user(t, "bob") // no authenticator app
	alice := f.user(t, "alice")
	secret, _ := f.enrolled(t, alice)
	r := &fakeRemote{code: "Token 0042"}
	f.s.SetRemote(r)

	// Off: only the app counts.
	if _, err := f.s.PrepareCode(ctx, bob, "123456", true); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("off: %v", err)
	}
	if r.asked != 0 {
		t.Fatal("RADIUS asked while off")
	}
	r.on = true
	// The code is sent as typed, spaces inside kept.
	p, err := f.s.PrepareCode(ctx, bob, " Token 0042 ", true)
	if err != nil || p.Method != MethodRADIUS {
		t.Fatalf("radius code: %+v, %v", p, err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if _, err := f.s.PrepareCode(ctx, bob, "wrong", true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("rejected: %v", err)
	}
	// The app's code comes first, without asking RADIUS.
	asked := r.asked
	f.at = f.at.Add(Period * time.Second) // the enrolment used the current step
	p, err = f.s.PrepareCode(ctx, alice, code(t, secret, f.at), true)
	if err != nil || p.Method != "totp" || r.asked != asked {
		t.Fatalf("app code: %+v, %v, asked %d", p, err, r.asked-asked)
	}
	// A code the app refuses goes on to RADIUS.
	if p, err = f.s.PrepareCode(ctx, alice, "Token 0042", true); err != nil || p.Method != MethodRADIUS {
		t.Fatalf("alice radius code: %+v, %v", p, err)
	}
	// Servers unreachable: unavailable, not a wrong code.
	r.err = radius.ErrUnreachable
	if _, err := f.s.PrepareCode(ctx, bob, "Token 0042", true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unreachable: %v", err)
	}
	r.err = radius.ErrChallenge
	if _, err := f.s.PrepareCode(ctx, bob, "Token 0042", true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("challenge: %v", err)
	}
}

// A RADIUS token as long as a recovery code reaches RADIUS when it is not
// one of the user's recovery codes; a real recovery code still works.
func TestRecoveryLengthTokenReachesRADIUS(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	_, codes := f.enrolled(t, alice)
	token := strings.Repeat("7", 16)
	r := &fakeRemote{on: true, code: token}
	f.s.SetRemote(r)
	p, err := f.s.PrepareCode(ctx, alice, token, true)
	if err != nil || p.Method != MethodRADIUS {
		t.Fatalf("16-character token: %+v, %v", p, err)
	}
	asked := r.asked
	if p, err = f.s.PrepareCode(ctx, alice, codes[0], true); err != nil || p.Method != "recovery_code" || r.asked != asked {
		t.Fatalf("recovery code: %+v, %v", p, err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
}

// With RADIUS, a user without an authenticator app registers a key with a
// RADIUS code, and the session that did so counts as one that showed a key.
func TestKeyRegistrationWithRADIUS(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	bob := f.user(t, "bob") // no authenticator app
	f.s.SetRemote(&fakeRemote{on: true, code: "Token 0042"})
	if err := f.s.SetWebAuthn(testOrigin + "/"); err != nil {
		t.Fatal(err)
	}
	sess := f.session(t, bob)
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sessions SET second_factor = 'radius' WHERE id = $1", sess)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	key := newSoftKey(t)
	options, err := f.s.BeginRegistration(ctx, bob, sess, "Token 0042")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.FinishRegistration(ctx, bob, sess, "Key", key.Create(t, options)); err != nil {
		t.Fatalf("finish: %v", err)
	}
	var factor string
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT second_factor FROM sessions WHERE id = $1", sess).Scan(&factor)
	}); err != nil {
		t.Fatal(err)
	}
	if factor != "webauthn" {
		t.Fatalf("second factor = %q", factor)
	}
}
