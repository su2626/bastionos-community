// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa/webauthntest"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

const (
	testOrigin = "https://bastion.example.test"
	testRPID   = "bastion.example.test"
)

func newSoftKey(t *testing.T) *webauthntest.Key { return webauthntest.New(t, testOrigin, testRPID) }

func (f *fixture) session(t *testing.T, u iam.User) uuid.UUID {
	id := uuid.New()
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	if err := f.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO sessions (id, user_id, token_hash, csrf_token, created_at, last_seen_at, idle_expires_at, expires_at)
			VALUES ($1, $2, $3, repeat('c', 43), now(), now(), now() + interval '1 hour', now() + interval '1 hour')`, id, u.ID, token)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// register adds k for u from session sess with a fresh TOTP code.
func (f *fixture) register(t *testing.T, u iam.User, secret string, sess uuid.UUID, k *webauthntest.Key, name string) (Key, error) {
	f.at = f.at.Add(Period * time.Second)
	options, err := f.s.BeginRegistration(t.Context(), u, sess, code(t, secret, f.at))
	if err != nil {
		return Key{}, err
	}
	return f.s.FinishRegistration(t.Context(), u, sess, name, k.Create(t, options))
}

func (f *fixture) signIn(t *testing.T, u iam.User, sess uuid.UUID, k *webauthntest.Key) (Proof, error) {
	options, err := f.s.BeginLogin(t.Context(), u, sess)
	if err != nil {
		return Proof{}, err
	}
	return f.s.PrepareLogin(t.Context(), u, sess, k.Get(t, options, u.ID[:]))
}

func TestWebAuthnRegistration(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	alice := f.user(t, "alice")
	sess := f.session(t, alice)
	key := newSoftKey(t)

	if _, err := f.s.BeginRegistration(ctx, alice, sess, "000000"); !errors.Is(err, ErrWebAuthnOff) {
		t.Fatalf("not configured: %v", err)
	}
	for _, bad := range []string{"not a url", "ftp://bastion.example.test", "http://127.0.0.1:8081", "https://[::1]"} {
		if err := f.s.SetWebAuthn(bad); err == nil || f.s.WebAuthnAvailable() {
			t.Fatalf("public URL %q accepted", bad)
		}
	}
	if err := f.s.SetWebAuthn(testOrigin + "/"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.BeginRegistration(ctx, alice, sess, "000000"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("without TOTP: %v", err)
	}
	secret, _ := f.enrolled(t, alice)
	f.at = f.at.Add(time.Minute)
	if _, err := f.s.BeginRegistration(ctx, alice, sess, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := f.s.FinishRegistration(ctx, alice, sess, "Key", key.Create(t, []byte(`{"publicKey":{"challenge":"AAAA"}}`))); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("finish without begin: %v", err)
	}

	k, err := f.register(t, alice, secret, sess, key, "  YubiKey 5C  ")
	if err != nil {
		t.Fatal(err)
	}
	if k.Name != "YubiKey 5C" {
		t.Fatalf("name %q", k.Name)
	}
	keys, err := f.s.Keys(ctx, alice.ID)
	if err != nil || len(keys) != 1 || keys[0].ID != k.ID || keys[0].LastUsedAt != nil {
		t.Fatalf("keys %+v %v", keys, err)
	}
	// The challenge was used.
	if _, err := f.s.FinishRegistration(ctx, alice, sess, "Again", key.Create(t, []byte(`{"publicKey":{"challenge":"AAAA"}}`))); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("challenge reused: %v", err)
	}
	// The same authenticator again.
	if _, err := f.register(t, alice, secret, sess, key, "Same"); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate: %v", err)
	}
	// Another origin: refused, and the challenge is gone.
	phish := newSoftKey(t)
	phish.Origin = "https://bastion.example.evil"
	if _, err := f.register(t, alice, secret, sess, phish, "Phish"); !errors.Is(err, ErrKeyRefused) {
		t.Fatalf("other origin: %v", err)
	}
	var pending int
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM webauthn_challenges").Scan(&pending)
	}); err != nil || pending != 0 {
		t.Fatalf("challenges left %d %v", pending, err)
	}
	// Names.
	f.at = f.at.Add(Period * time.Second)
	if _, err := f.s.FinishRegistration(ctx, alice, sess, " ", nil); !errors.Is(err, ErrBadKeyName) {
		t.Fatalf("empty name: %v", err)
	}
	if _, err := f.s.FinishRegistration(ctx, alice, sess, strings.Repeat("é", MaxKeyName+1), nil); !errors.Is(err, ErrBadKeyName) {
		t.Fatalf("long name: %v", err)
	}
	// An expired ceremony.
	f.at = f.at.Add(Period * time.Second)
	options, err := f.s.BeginRegistration(ctx, alice, sess, code(t, secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	f.at = f.at.Add(ChallengeTTL + time.Second)
	if _, err := f.s.FinishRegistration(ctx, alice, sess, "Late", newSoftKey(t).Create(t, options)); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("expired: %v", err)
	}
	// Up to MaxKeys.
	for i := 1; i < MaxKeys; i++ {
		if _, err := f.register(t, alice, secret, sess, newSoftKey(t), "Key"); err != nil {
			t.Fatalf("key %d: %v", i+1, err)
		}
	}
	if _, err := f.register(t, alice, secret, sess, newSoftKey(t), "One too many"); !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("over the limit: %v", err)
	}
}

func TestWebAuthnSignIn(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	if err := f.s.SetWebAuthn(testOrigin); err != nil {
		t.Fatal(err)
	}
	alice, bob := f.user(t, "alice"), f.user(t, "bob")
	secret, _ := f.enrolled(t, alice)
	bobSecret, _ := f.enrolled(t, bob)
	full := f.session(t, alice)
	if _, err := f.s.BeginLogin(ctx, alice, full); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("no key: %v", err)
	}
	key := newSoftKey(t)
	k, err := f.register(t, alice, secret, full, key, "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	bobKey := newSoftKey(t)
	if _, err := f.register(t, bob, bobSecret, f.session(t, bob), bobKey, "Bob's"); err != nil {
		t.Fatal(err)
	}

	partial := f.session(t, alice)
	if _, err := f.s.PrepareLogin(ctx, alice, partial, nil); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("without begin: %v", err)
	}
	p, err := f.signIn(t, alice, partial, key)
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != "webauthn" {
		t.Fatalf("method %q", p.Method)
	}
	if err := f.commit(t, p); err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, p); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("proof used twice: %v", err)
	}
	keys, err := f.s.Keys(ctx, alice.ID)
	if err != nil || keys[0].ID != k.ID || keys[0].LastUsedAt == nil || !keys[0].LastUsedAt.Equal(f.at) {
		t.Fatalf("last use %+v %v", keys, err)
	}

	// Two proofs prepared with the same key state: only one commits.
	a, err := f.signIn(t, alice, partial, key)
	if err != nil {
		t.Fatal(err)
	}
	other := f.session(t, alice)
	b, err := f.signIn(t, alice, other, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, a); err != nil {
		t.Fatal(err)
	}
	if err := f.commit(t, b); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("concurrent use: %v", err)
	}

	// A counter that goes back: the key may be cloned.
	clone := *key
	clone.Counter -= 2
	if _, err := f.signIn(t, alice, partial, &clone); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("cloned key: %v", err)
	}
	// Another user's key, a bad signature, another origin.
	if _, err := f.signIn(t, alice, partial, bobKey); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("bob's key: %v", err)
	}
	forged := *key
	forged.Priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := f.signIn(t, alice, partial, &forged); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("bad signature: %v", err)
	}
	phish := *key
	phish.Origin = "https://bastion.example.evil"
	if _, err := f.signIn(t, alice, partial, &phish); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("other origin: %v", err)
	}
	// A failure uses the challenge up.
	options, err := f.s.BeginLogin(ctx, alice, partial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.PrepareLogin(ctx, alice, partial, forged.Get(t, options, alice.ID[:])); !errors.Is(err, ErrInvalidCode) {
		t.Fatal(err)
	}
	if _, err := f.s.PrepareLogin(ctx, alice, partial, key.Get(t, options, alice.ID[:])); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("retry on a used challenge: %v", err)
	}
	// A registration challenge is not a sign-in one.
	f.at = f.at.Add(Period * time.Second)
	reg, err := f.s.BeginRegistration(ctx, alice, partial, code(t, secret, f.at))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.PrepareLogin(ctx, alice, partial, key.Get(t, reg, alice.ID[:])); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("registration challenge: %v", err)
	}

	// Removing the key.
	if ok, err := f.s.RemoveKey(ctx, bob.ID, k.ID, false); err != nil || ok {
		t.Fatalf("bob removes alice's key: %v %v", ok, err)
	}
	if ok, err := f.s.RemoveKey(ctx, alice.ID, k.ID, false); err != nil || !ok {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if _, err := f.signIn(t, alice, partial, key); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("after removal: %v", err)
	}

	// Disabling the TOTP removes the keys; so does a reset.
	if _, err := f.register(t, alice, secret, full, key, "Laptop"); err != nil {
		t.Fatal(err)
	}
	f.at = f.at.Add(Period * time.Second)
	if err := f.s.Disable(ctx, alice.ID, code(t, secret, f.at)); err != nil {
		t.Fatal(err)
	}
	if keys, err := f.s.Keys(ctx, alice.ID); err != nil || len(keys) != 0 {
		t.Fatalf("keys after disable %+v %v", keys, err)
	}
	if _, err := f.s.Reset(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if keys, err := f.s.Keys(ctx, bob.ID); err != nil || len(keys) != 0 {
		t.Fatalf("keys after reset %+v %v", keys, err)
	}

	var actions []string
	if err := f.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT e->'data'->>'action' FROM
				(SELECT seq, convert_from(envelope, 'UTF8')::jsonb AS e FROM audit_events WHERE org_id = $1) x
			WHERE e->'data'->>'resource' = 'user_mfa' AND e->'target'->>'user_id' = $2 ORDER BY seq`, store.SystemOrgID, alice.ID.String())
		if err != nil {
			return err
		}
		actions, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(actions, ",") != "enroll,add_key,remove_key,add_key,disable" {
		t.Fatalf("audit %v", actions)
	}
}
