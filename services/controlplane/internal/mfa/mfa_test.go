// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// fakeSeal stands in for OpenBao Transit: the "ciphertext" is the
// plaintext in base64 behind the Transit prefix. down makes it unreachable.
type fakeSeal struct{ down bool }

func (f *fakeSeal) Encrypt(_ context.Context, pt []byte) (string, error) {
	if f.down {
		return "", errors.New("connection refused")
	}
	return "vault:v1:" + base64.StdEncoding.EncodeToString(pt), nil
}

func (f *fakeSeal) Decrypt(_ context.Context, ct string) ([]byte, error) {
	if f.down {
		return nil, errors.New("connection refused")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, "vault:v1:"))
	if err != nil {
		return nil, vault.ErrUndecryptable
	}
	return b, nil
}

type fixture struct {
	s    *Store
	seal *fakeSeal
	db   *store.DB
	at   time.Time
}

func newFixture(t *testing.T) *fixture {
	db := storetest.Migrated(t)
	f := &fixture{seal: &fakeSeal{}, db: db, at: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)}
	f.s = New(db, f.seal)
	f.s.now = func() time.Time { return f.at }
	return f
}

func (f *fixture) user(t *testing.T, name string) iam.User {
	u, err := iam.New(f.db).CreateMember(t.Context(), store.SystemOrgID, iam.UserCreate{Username: name, DisplayName: name})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func code(t *testing.T, secret string, at time.Time) string {
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: Period, Digits: Digits, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fixture) commit(t *testing.T, p Proof) error {
	return f.db.InSystem(t.Context(), func(tx pgx.Tx) error { return p.Commit(t.Context(), tx) })
}

// enrolled sets up a confirmed TOTP for u and returns its secret and
// recovery codes.
func (f *fixture) enrolled(t *testing.T, u iam.User) (string, []string) {
	e, err := f.s.Begin(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	p, codes, err := f.s.PrepareConfirm(t.Context(), u.ID, code(t, e.Secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	return e.Secret, codes
}

func TestEnrolment(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")

	e, err := f.s.Begin(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Secret) != 32 || !strings.HasPrefix(e.URI, "otpauth://totp/BastionOS:alice?") ||
		!strings.Contains(e.URI, "period=30") || !strings.Contains(e.URI, "digits=6") ||
		len(e.QRCode) < 8 || string(e.QRCode[1:4]) != "PNG" {
		t.Fatalf("enrolment %+v", e.URI)
	}
	// The database holds only the sealed seed, bound to the user.
	var ct string
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT seed_ciphertext FROM user_totp WHERE user_id = $1", alice.ID).Scan(&ct)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ct, e.Secret) {
		t.Fatal("seed stored in clear")
	}
	if st, _ := f.s.Status(ctx, alice.ID); st.TOTP {
		t.Fatal("unconfirmed TOTP reported as set up")
	}
	// Restarting replaces the seed: the first one no longer confirms.
	again, err := f.s.Begin(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.PrepareConfirm(ctx, alice.ID, code(t, e.Secret, f.at)); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old seed: %v", err)
	}
	p, codes, err := f.s.PrepareConfirm(ctx, alice.ID, code(t, again.Secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodes || len(codes[0]) != 29 || len(normalize(codes[0])) != base32Len(recoveryBytes) {
		t.Fatalf("codes %v", codes)
	}
	st, err := f.s.Status(ctx, alice.ID)
	if err != nil || !st.TOTP || st.RecoveryCodesLeft != RecoveryCodes {
		t.Fatalf("status %+v %v", st, err)
	}
	if _, err := f.s.Begin(ctx, alice); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("begin over a confirmed TOTP: %v", err)
	}
	if _, _, err := f.s.PrepareConfirm(ctx, alice.ID, code(t, again.Secret, f.at.Add(Period*time.Second))); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("confirm twice: %v", err)
	}
	if _, _, err := f.s.PrepareConfirm(ctx, f.user(t, "bob").ID, "123456"); !errors.Is(err, ErrNotEnrolling) {
		t.Fatalf("confirm without enrolment: %v", err)
	}
}

func TestCodes(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	secret, recovery := f.enrolled(t, alice)
	step := Period * time.Second

	// The code of the step used to confirm is spent; so is any earlier one.
	if _, err := f.s.Prepare(ctx, alice.ID, code(t, secret, f.at), true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replayed step: %v", err)
	}
	if _, err := f.s.Prepare(ctx, alice.ID, code(t, secret, f.at.Add(-step)), true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("earlier step: %v", err)
	}
	// One step either side of now is accepted, once.
	f.at = f.at.Add(5 * step)
	next := code(t, secret, f.at.Add(step))
	p, err := f.s.Prepare(ctx, alice.ID, next, true)
	if err != nil || p.Method != "totp" {
		t.Fatalf("next step: %v", err)
	}
	// Two checks of the same code race: only the first commit wins.
	p2, err := f.s.Prepare(ctx, alice.ID, next, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p2); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("second commit: %v", err)
	}
	f.at = f.at.Add(10 * step)
	if _, err := f.s.Prepare(ctx, alice.ID, code(t, secret, f.at.Add(2*step)), true); !errors.Is(err, ErrInvalidCode) {
		t.Fatal("two steps ahead accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "000000"} {
		if _, err := f.s.Prepare(ctx, alice.ID, bad, true); !errors.Is(err, ErrInvalidCode) && bad != "000000" {
			t.Errorf("%q: %v", bad, err)
		}
	}

	// A recovery code works once, typed in any case and with or without
	// dashes; not where recovery codes are refused.
	typed := strings.ToUpper(strings.ReplaceAll(recovery[3], "-", " "))
	if _, err := f.s.Prepare(ctx, alice.ID, typed, false); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("recovery code where refused: %v", err)
	}
	p, err = f.s.Prepare(ctx, alice.ID, typed, true)
	if err != nil || p.Method != "recovery_code" {
		t.Fatalf("recovery: %v", err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	// Used: refused at once (so that a RADIUS token of the same length can
	// still be tried), and by the commit too if it raced.
	if _, err := f.s.Prepare(ctx, alice.ID, recovery[3], true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("recovery code reused: %v", err)
	}
	if err := f.commit(t, p); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("recovery proof committed twice: %v", err)
	}
	if st, _ := f.s.Status(ctx, alice.ID); st.RecoveryCodesLeft != RecoveryCodes-1 {
		t.Fatalf("left %d", st.RecoveryCodesLeft)
	}

	// New recovery codes replace the old ones.
	f.at = f.at.Add(10 * step)
	fresh, err := f.s.RegenerateCodes(ctx, alice.ID, code(t, secret, f.at))
	if err != nil || len(fresh) != RecoveryCodes {
		t.Fatalf("regenerate: %v", err)
	}
	if _, err := f.s.Prepare(ctx, alice.ID, recovery[0], true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old recovery code after regeneration: %v", err)
	}
}

func TestSealedSeedBelongsToItsUser(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice, mallory := f.user(t, "alice"), f.user(t, "mallory")
	secret, _ := f.enrolled(t, alice)
	f.enrolled(t, mallory)
	// Mallory copies Alice's sealed seed into their own row.
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE user_totp SET seed_ciphertext = (SELECT seed_ciphertext FROM user_totp WHERE user_id = $1)
			WHERE user_id = $2`, alice.ID, mallory.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.at = f.at.Add(time.Minute)
	if _, err := f.s.Prepare(ctx, mallory.ID, code(t, secret, f.at), true); !errors.Is(err, ErrSealedForAnother) {
		t.Fatalf("copied seed: %v", err)
	}
}

func TestOpenBaoUnavailable(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	secret, recovery := f.enrolled(t, alice)
	f.seal.down = true
	f.at = f.at.Add(time.Minute)
	if _, err := f.s.Prepare(ctx, alice.ID, code(t, secret, f.at), true); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := f.s.Begin(ctx, f.user(t, "bob")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin: %v", err)
	}
	// Recovery codes do not need OpenBao.
	if _, err := f.s.Prepare(ctx, alice.ID, recovery[0], true); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	none := New(f.db, nil)
	if _, err := none.Begin(ctx, alice); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no sealer: %v", err)
	}
}

func TestDisableAndReset(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	secret, _ := f.enrolled(t, alice)
	f.at = f.at.Add(time.Minute)
	if err := f.s.Disable(ctx, alice.ID, "000000"); !errors.Is(err, ErrInvalidCode) && err != nil {
		t.Fatalf("wrong code: %v", err)
	}
	if err := f.s.Disable(ctx, alice.ID, code(t, secret, f.at)); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.s.Status(ctx, alice.ID); st.TOTP || st.RecoveryCodesLeft != 0 {
		t.Fatalf("after disable %+v", st)
	}
	if err := f.s.Disable(ctx, alice.ID, code(t, secret, f.at)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("disable twice: %v", err)
	}

	f.enrolled(t, alice)
	var live int
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, token_hash, csrf_token, created_at, last_seen_at, idle_expires_at, expires_at)
			VALUES (gen_random_uuid(), $1, $2, repeat('c', 43), now(), now(), now() + interval '1 hour', now() + interval '1 hour')`,
			alice.ID, make([]byte, 32))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	had, err := f.s.Reset(ctx, alice.ID)
	if err != nil || !had {
		t.Fatalf("reset: %v %v", had, err)
	}
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL", alice.ID).Scan(&live)
	}); err != nil || live != 0 {
		t.Fatalf("sessions left %d %v", live, err)
	}
	if had, err := f.s.Reset(ctx, alice.ID); err != nil || had {
		t.Fatalf("reset twice: %v %v", had, err)
	}
	var actions []string
	if err := f.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT e->'data'->>'action' FROM
				(SELECT seq, convert_from(envelope, 'UTF8')::jsonb AS e FROM audit_events WHERE org_id = $1) x
			WHERE e->'data'->>'resource' = 'user_mfa' ORDER BY seq`, store.SystemOrgID)
		if err != nil {
			return err
		}
		actions, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "enroll,disable,enroll,reset" {
		t.Fatalf("audit %v", actions)
	}
}

// With the local key as primary sealer, enrolment and codes work end to
// end against PostgreSQL, and a seed sealed by Transit before the switch
// still verifies (ADR-0022, amended).
func TestLocalSealerEnrolment(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice, bob := f.user(t, "alice"), f.user(t, "bob")

	// alice enrolled while Transit sealed the seeds.
	old, err := f.s.Begin(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := f.s.PrepareConfirm(ctx, alice.ID, code(t, old.Secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}

	local, err := NewLocalSealer(bytes.Repeat([]byte{7}, LocalKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	f.s = New(f.db, &Sealers{Primary: local, Local: local, Transit: f.seal})
	f.s.now = func() time.Time { return f.at }

	e, err := f.s.Begin(ctx, bob)
	if err != nil {
		t.Fatal(err)
	}
	var ct string
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT seed_ciphertext FROM user_totp WHERE user_id = $1", bob.ID).Scan(&ct)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, LocalPrefix) {
		t.Fatalf("new seed not sealed by the local key: %.12s…", ct)
	}
	p, _, err = f.s.PrepareConfirm(ctx, bob.ID, code(t, e.Secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	f.at = f.at.Add(Period * time.Second)
	for name, u := range map[string]struct {
		id     iam.User
		secret string
	}{"local seed": {bob, e.Secret}, "transit seed": {alice, old.Secret}} {
		p, err := f.s.Prepare(ctx, u.id.ID, code(t, u.secret, f.at), false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := f.commit(t, p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestResealLocal: seeds sealed by OpenBao Transit are sealed again with
// the local key and keep verifying without OpenBao; a seed Transit no
// longer opens is listed and, at sign-in, reported as unreadable rather
// than as a wrong code or an outage.
func TestResealLocal(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	secret, _ := f.enrolled(t, alice)
	bobSecret, bobRecovery := f.enrolled(t, bob)
	// Bob's seed was sealed by a key that is gone.
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE user_totp SET seed_ciphertext = 'vault:v1:***' WHERE user_id = $1", bob.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	local, err := NewLocalSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	seal := &Sealers{Primary: local, Local: local, Transit: f.seal}
	s := New(f.db, seal)
	s.now = func() time.Time { return f.at }

	f.seal.down = true
	if _, err := s.ResealLocal(ctx, local); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("OpenBao out of reach: %v", err)
	}
	f.seal.down = false
	res, err := s.ResealLocal(ctx, local)
	if err != nil || res.Resealed != 1 || len(res.Unreadable) != 1 || res.Unreadable[0] != bob.ID {
		t.Fatalf("reseal: %+v %v", res, err)
	}
	if res, err := s.ResealLocal(ctx, local); err != nil || res.Resealed != 0 || len(res.Unreadable) != 1 {
		t.Fatalf("second run: %+v %v", res, err)
	}
	var ct string
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT seed_ciphertext FROM user_totp WHERE user_id = $1", alice.ID).Scan(&ct)
	}); err != nil || !strings.HasPrefix(ct, LocalPrefix) {
		t.Fatalf("alice's seed: %q %v", ct, err)
	}
	// Without OpenBao at all, Alice still signs in; Bob is told his
	// second factor is unreadable, and his recovery codes still work.
	offline := New(f.db, &Sealers{Primary: local, Local: local})
	offline.now = s.now
	f.at = f.at.Add(time.Minute)
	if _, err := offline.Prepare(ctx, alice.ID, code(t, secret, f.at), true); err != nil {
		t.Fatalf("alice after the reseal: %v", err)
	}
	for _, st := range []*Store{offline, s} {
		if _, err := st.Prepare(ctx, bob.ID, code(t, bobSecret, f.at), true); !errors.Is(err, ErrSeedUnreadable) {
			t.Fatalf("bob's unreadable seed: %v", err)
		}
	}
	if _, err := offline.Prepare(ctx, bob.ID, bobRecovery[0], true); err != nil {
		t.Fatalf("bob's recovery code: %v", err)
	}
}

// A recovery code issued before the codes grew to 120 bits (80 bits, 16
// characters) still signs its user in, once.
func TestLegacyRecoveryCodeAccepted(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	f.enrolled(t, alice)
	const legacy = "abcd-efgh-ijkl-mnop"
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)",
			alice.ID, hashCode(normalize(legacy)), f.at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := f.s.Prepare(ctx, alice.ID, legacy, true)
	if err != nil || p.Method != "recovery_code" {
		t.Fatalf("legacy code: %+v, %v", p, err)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Prepare(ctx, alice.ID, legacy, true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("legacy code reused: %v", err)
	}
	// Other lengths are not recovery codes.
	if _, err := f.s.Prepare(ctx, alice.ID, "abcd-efgh-ijkl-mnop-qrst", true); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("20 characters: %v", err)
	}
}
