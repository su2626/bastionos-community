// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package radius

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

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
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, "vault:v1:"))
}

func ptr[T any](v T) *T { return &v }

func update(servers ...string) Update {
	return Update{Enabled: true, Servers: servers, Secret: ptr("s3cret-shared-16b"), NASIdentifier: "bastion-test",
		TimeoutSeconds: 1, UserAttribute: AttrUsername}
}

func TestSettingsStoredAndChecked(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	seal := &fakeSeal{}
	s := New(db, seal)
	admin, err := iam.New(db).CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	alice, err := iam.New(db).CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "alice", DisplayName: "Alice", Email: "alice@corp.example"})
	if err != nil {
		t.Fatal(err)
	}

	st, err := s.Settings(ctx)
	if err != nil || st.Enabled || st.HasSecret || len(st.Servers) != 0 || st.NASIdentifier != "bastionos" || st.TimeoutSeconds != 5 {
		t.Fatalf("defaults: %+v, %v", st, err)
	}
	if on, err := s.Active(ctx); err != nil || on {
		t.Fatalf("active by default: %v, %v", on, err)
	}

	// Turning on needs a server and a secret.
	u := update()
	if _, err := s.Set(ctx, u, admin); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("no server: %v", err)
	}
	u = update("127.0.0.1:1")
	u.Secret = nil
	if _, err := s.Set(ctx, u, admin); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("no secret: %v", err)
	}
	for _, bad := range []func(*Update){
		func(u *Update) { u.Servers = []string{"a", "b", "c", "d"} },
		func(u *Update) { u.Servers = []string{"a", "a:1812"} },
		func(u *Update) { u.Secret = ptr("short") },
		func(u *Update) { u.TimeoutSeconds = 31 },
		func(u *Update) { u.UserAttribute = "uid" },
		func(u *Update) { u.NASIdentifier = "a\nb" },
	} {
		u := update("radius.corp")
		bad(&u)
		if _, err := s.Set(ctx, u, admin); !errors.Is(err, ErrInvalidSettings) {
			t.Errorf("%+v accepted: %v", u, err)
		}
	}
	// The sealer down: nothing is stored.
	seal.down = true
	if _, err := s.Set(ctx, update("radius.corp"), admin); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sealer down: %v", err)
	}
	seal.down = false

	// The servers' answer, as the Enterprise build's client would give it.
	type sent struct{ server, user, code string }
	var got sent
	accept := sent{"radius.corp:1812", "alice", "123456"}
	send := func(_ context.Context, cfg Config, user, code string) error {
		if string(cfg.Secret) != "s3cret-shared-16b" || cfg.NASIdentifier != "bastion-test" || cfg.Timeout != time.Second {
			return ErrUnavailable
		}
		got = sent{cfg.Servers[0], user, code}
		if got != accept {
			return ErrRejected
		}
		return nil
	}
	st, err = s.Set(ctx, update("radius.corp"), admin)
	if err != nil || !st.Enabled || !st.HasSecret || st.Servers[0] != "radius.corp:1812" || st.UpdatedByName != "admin" {
		t.Fatalf("set: %+v, %v", st, err)
	}
	if on, err := s.Active(ctx); err != nil || !on {
		t.Fatalf("active: %v, %v", on, err)
	}
	// The Community build sends nothing: turned on, every code is refused
	// as unavailable, never let through.
	if err := s.Check(ctx, alice, "123456"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("community: %v", err)
	}
	s.Send = send
	if err := s.Check(ctx, alice, "123456"); err != nil {
		t.Fatalf("right code: %v", err)
	}
	if err := s.Check(ctx, alice, "000000"); !errors.Is(err, ErrRejected) {
		t.Fatalf("wrong code: %v", err)
	}
	// By e-mail address, the secret kept.
	u = update("radius.corp")
	u.Secret, u.UserAttribute = nil, AttrEmail
	if _, err := s.Set(ctx, u, admin); err != nil {
		t.Fatal(err)
	}
	accept = sent{"radius.corp:1812", "alice@corp.example", "654321"}
	if err := s.Check(ctx, alice, "654321"); err != nil {
		t.Fatalf("by e-mail: %v (%+v)", err, got)
	}

	// The audit trail has the changes, never the secret.
	var n int
	var leaked bool
	if err := db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(position('s3cret' in convert_from(envelope, 'UTF8')) > 0), false)
			FROM audit_events WHERE org_id = $1 AND schema = $2`, store.SystemOrgID, SettingsChanged).Scan(&n, &leaked)
	}); err != nil {
		t.Fatal(err)
	}
	if n != 2 || leaked {
		t.Fatalf("audit: %d events, secret leaked %v", n, leaked)
	}
}

// The ciphertext of something else does not open as the secret.
func TestSecretBoundToItsUse(t *testing.T) {
	s := New(nil, &fakeSeal{})
	ct, _ := (&fakeSeal{}).Encrypt(t.Context(), []byte("a TOTP seed"))
	if _, err := s.secret(t.Context(), ct); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("foreign ciphertext: %v", err)
	}
}

// The shared secret serves only the servers it was typed for: another
// server asks for it again, any other setting keeps it.
func TestSecretStaysWithItsServers(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	s := New(db, &fakeSeal{})
	admin, err := iam.New(db).CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(ctx, update("r1.corp", "r2.corp"), admin); err != nil {
		t.Fatal(err)
	}
	keep := func(servers ...string) Update {
		u := update(servers...)
		u.Secret = nil
		return u
	}
	for _, servers := range [][]string{{"other.corp"}, {"r1.corp", "r2.corp", "r3.corp"}, {"r1.corp:1645"}} {
		if _, err := s.Set(ctx, keep(servers...), admin); !errors.Is(err, ErrSecretRequired) {
			t.Errorf("%v without the secret: %v", servers, err)
		}
	}
	off := keep("other.corp")
	off.Enabled = false
	if _, err := s.Set(ctx, off, admin); !errors.Is(err, ErrSecretRequired) {
		t.Errorf("turned off with another server: %v", err)
	}
	u := keep("r2.corp:1812", "r1.corp")
	u.TimeoutSeconds, u.NASIdentifier = 3, "other"
	if st, err := s.Set(ctx, u, admin); err != nil || !st.HasSecret {
		t.Fatalf("same servers: %+v %v", st, err)
	}
	if st, err := s.Set(ctx, keep("r1.corp"), admin); err != nil || !st.HasSecret {
		t.Fatalf("one server less: %+v %v", st, err)
	}
	if st, err := s.Set(ctx, update("other.corp"), admin); err != nil || st.Servers[0] != "other.corp:1812" {
		t.Fatalf("typed again: %+v %v", st, err)
	}
}
