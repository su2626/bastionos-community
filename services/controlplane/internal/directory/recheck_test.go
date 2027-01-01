// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// liveDirectory is a Source and a Checker over entries by external ID.
type liveDirectory struct {
	users   map[string]Entry
	failing error
	near    bool
	bindErr error
	asked   []string // by States
	binds   int
}

func (l *liveDirectory) Fetch(context.Context) (Snapshot, error) {
	var snap Snapshot
	for _, e := range l.users {
		snap.Users = append(snap.Users, e)
	}
	return snap, nil
}
func (l *liveDirectory) Close() error { return nil }
func (l *liveDirectory) States(_ context.Context, ids []string) (map[string]Entry, error) {
	l.asked = ids
	out := map[string]Entry{}
	for _, id := range ids {
		if e, ok := l.users[id]; ok {
			out[id] = e
		}
	}
	return out, l.failing
}
func (l *liveDirectory) Lookup(_ context.Context, id string) (Entry, string, error) {
	e, ok := l.users[id]
	if !ok {
		return Entry{}, "", errNotFound
	}
	return e, e.DN, nil
}
func (l *liveDirectory) NearLockout(context.Context, Entry) bool { return l.near }
func (l *liveDirectory) CheckPassword(context.Context, string, string) error {
	l.binds++
	return l.bindErr
}

func newLiveDirectory(t *testing.T, names ...string) (*Store, uuid.UUID, uuid.UUID, *liveDirectory, map[string]uuid.UUID) {
	t.Helper()
	s, org, id := newFakeDirectory(t)
	tag := uuid.NewString()[:6]
	l := &liveDirectory{users: map[string]Entry{}}
	for _, n := range names {
		l.users[n] = Entry{ExternalID: n, DN: "uid=" + n + ",dc=x", Username: n + tag}
	}
	s.Dial = func(context.Context, Directory, string) (Source, error) { return l, nil }
	s.DialChecker = func(context.Context, Directory, string) (Checker, error) { return l, nil }
	if run, err := s.Sync(t.Context(), org, id, Options{}); err != nil || run.Status != RunOK {
		t.Fatalf("sync = %+v %v", run, err)
	}
	users := map[string]uuid.UUID{}
	for _, n := range names {
		u, err := iam.New(s.db).GetUserByUsername(t.Context(), n+tag)
		if err != nil {
			t.Fatal(err)
		}
		users[n] = u.ID
	}
	return s, org, id, l, users
}

func (s *Store) testExec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := s.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), sql, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func (s *Store) testSession(t *testing.T, user uuid.UUID) {
	t.Helper()
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	s.testExec(t, `INSERT INTO sessions (id, user_id, token_hash, csrf_token, created_at, last_seen_at, idle_expires_at, expires_at)
		VALUES ($1, $2, $3, $4, now(), now(), now() + interval '1 hour', now() + interval '1 hour')`,
		uuid.New(), user, token, strings.Repeat("c", 43))
}

func (s *Store) testToken(t *testing.T, user uuid.UUID) {
	t.Helper()
	hash := make([]byte, 32)
	_, _ = rand.Read(hash)
	s.testExec(t, `INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, preset, created_at, expires_at)
		VALUES ($1, $2, 't', 'abcdefgh', $3, 'read', now(), now() + interval '1 day')`, uuid.New(), user, hash)
}

// live returns whether user is active, and what still works for them.
func (s *Store) live(t *testing.T, user uuid.UUID) (active bool, sessions, tokens int) {
	t.Helper()
	if err := s.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT status = 'active',
				(SELECT count(*) FROM sessions WHERE user_id = u.id AND revoked_at IS NULL),
				(SELECT count(*) FROM api_tokens WHERE user_id = u.id AND revoked_at IS NULL)
			FROM users u WHERE id = $1`, user).Scan(&active, &sessions, &tokens)
	}); err != nil {
		t.Fatal(err)
	}
	return active, sessions, tokens
}

func TestRecheckEndsWhatADisabledUserHolds(t *testing.T) {
	s, org, id, l, users := newLiveDirectory(t, "expired", "gone", "fine", "away")
	ctx := t.Context()
	// Nobody is connected: the directory is not even asked.
	if n, err := s.Recheck(ctx, org, id); n != 0 || err != nil || l.asked != nil {
		t.Fatalf("nobody connected: %d %v, asked %v", n, err, l.asked)
	}
	s.testSession(t, users["expired"])
	s.testToken(t, users["expired"])
	s.testToken(t, users["gone"])
	s.testSession(t, users["fine"])
	e := l.users["expired"]
	e.Disabled, e.Refusal = true, RefusedExpired
	l.users["expired"] = e
	delete(l.users, "gone")
	delete(l.users, "away") // holds nothing: left to the next run

	// A directory that fails disables nobody.
	l.failing = errors.New("down")
	if n, err := s.Recheck(ctx, org, id); n != 0 || err == nil {
		t.Fatalf("failing directory: %d %v", n, err)
	}
	if active, _, _ := s.live(t, users["gone"]); !active {
		t.Fatal("disabled by a failing directory")
	}
	l.failing = nil
	if n, err := s.Recheck(ctx, org, id); n != 2 || err != nil {
		t.Fatalf("recheck = %d %v", n, err)
	}
	if slices.Sort(l.asked); !slices.Equal(l.asked, []string{"expired", "fine", "gone"}) {
		t.Errorf("asked about %v", l.asked)
	}
	for _, n := range []string{"expired", "gone"} {
		if active, sessions, tokens := s.live(t, users[n]); active || sessions != 0 || tokens != 0 {
			t.Errorf("%s: active %v, %d sessions, %d tokens", n, active, sessions, tokens)
		}
	}
	if active, sessions, _ := s.live(t, users["fine"]); !active || sessions != 1 {
		t.Errorf("fine: active %v, %d sessions", active, sessions)
	}
	if active, _, _ := s.live(t, users["away"]); !active {
		t.Error("away was disabled without having been asked about")
	}

	// Extended in the directory: the next run enables the user again, and
	// what they held before stays ended (ADR-0141).
	e.Disabled, e.Refusal = false, ""
	l.users["expired"] = e
	if run, err := s.Sync(ctx, org, id, Options{}); err != nil || run.Status != RunOK {
		t.Fatalf("sync = %+v %v", run, err)
	}
	if active, sessions, tokens := s.live(t, users["expired"]); !active || sessions != 0 || tokens != 0 {
		t.Errorf("after the extension: active %v, %d sessions, %d tokens", active, sessions, tokens)
	}
}

func TestRecheckMassGuard(t *testing.T) {
	var names []string
	for i := range guardMin + 1 {
		names = append(names, fmt.Sprintf("u%d", i))
	}
	s, org, id, l, users := newLiveDirectory(t, names...)
	for _, u := range users {
		s.testSession(t, u)
	}
	clear(l.users)
	n, err := s.Recheck(t.Context(), org, id)
	if n != 0 || err == nil || !strings.HasPrefix(err.Error(), "MASS_DISABLE") {
		t.Fatalf("recheck = %d %v", n, err)
	}
	if active, sessions, _ := s.live(t, users["u0"]); !active || sessions != 1 {
		t.Errorf("u0: active %v, %d sessions", active, sessions)
	}
}

// What Active Directory says of the account holds for the password and for
// what stands in its place.
func TestVerifyAccountState(t *testing.T) {
	s, _, _, l, users := newLiveDirectory(t, "u")
	ctx, u := t.Context(), users["u"]
	plain := l.users["u"]
	reason := func(err error) string {
		var r *Refusal
		if errors.As(err, &r) {
			return r.Reason
		}
		return fmt.Sprint(err)
	}
	for name, c := range map[string]struct {
		change        func(e *Entry)
		near          bool
		bindErr       error
		password, key string
		binds         int
	}{
		"plain":            {password: "<nil>", key: "<nil>", binds: 1},
		"expired":          {change: func(e *Entry) { e.Disabled, e.Refusal = true, RefusedExpired }, password: RefusedExpired, key: RefusedExpired},
		"locked":           {change: func(e *Entry) { e.Locked = true }, password: RefusedLocked, key: RefusedLocked},
		"password expired": {change: func(e *Entry) { e.PasswordExpired = true }, bindErr: refuse(RefusedPasswordExpired), password: RefusedPasswordExpired, key: RefusedPasswordExpired, binds: 1},
		"wrong, expired":   {change: func(e *Entry) { e.PasswordExpired = true }, bindErr: errWrongPassword, password: RefusedPassword, key: RefusedPasswordExpired, binds: 1},
		"near the lockout": {near: true, password: RefusedLockoutGuard, key: "<nil>"},
	} {
		t.Run(name, func(t *testing.T) {
			e := plain
			if c.change != nil {
				c.change(&e)
			}
			l.users["u"], l.near, l.bindErr, l.binds = e, c.near, c.bindErr, 0
			if _, err := s.Verify(ctx, u, "pw"); reason(err) != c.password {
				t.Errorf("password: %v, want %s", err, c.password)
			}
			if l.binds != c.binds {
				t.Errorf("%d binds, want %d", l.binds, c.binds)
			}
			if _, err := s.Present(ctx, u); reason(err) != c.key {
				t.Errorf("key: %v, want %s", err, c.key)
			}
		})
	}
	if !refuse(RefusedPasswordExpired).PasswordExpired() || refuse(RefusedPassword).PasswordExpired() {
		t.Error("PasswordExpired")
	}
}

func TestIntegrationStates(t *testing.T) {
	e := ldapTestEnv(t)
	caPEM, err := os.ReadFile(e.ca)
	if err != nil {
		t.Fatal(err)
	}
	tag := uuid.NewString()[:6]
	seed := newSeeder(t, e, string(caPEM))
	seed.user("ann"+tag, "Ann", "")
	seed.user("ben"+tag, "Ben", "")
	d := Directory{Flavor: FlavorOpenLDAP, URL: e.url, CAPEM: string(caPEM), BindDN: e.adminDN,
		UserBaseDN: "ou=people," + seed.ou, UserFilter: "(objectClass=inetOrgPerson)", IDAttribute: "entryUUID",
		UsernameAttribute: "uid", GroupBaseDN: "ou=groups," + seed.ou, GroupFilter: "(objectClass=groupOfNames)"}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	src, err := DialLDAP(ctx, d, e.adminPW)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	snap, err := src.Fetch(ctx)
	if err != nil || len(snap.Users) != 2 {
		t.Fatalf("fetch = %+v %v", snap, err)
	}
	r := src.(StateReader)
	// More than one batch, only one of them known.
	ids := []string{snap.Users[0].ExternalID}
	for range recheckBatch + 5 {
		ids = append(ids, uuid.NewString())
	}
	got, err := r.States(ctx, ids)
	if err != nil || len(got) != 1 || got[ids[0]].Username != snap.Users[0].Username {
		t.Fatalf("states = %+v %v", got, err)
	}
	// None of them, in a scope that answers: they left.
	if got, err := r.States(ctx, ids[1:3]); err != nil || len(got) != 0 {
		t.Fatalf("unknown users: %+v %v", got, err)
	}
	// None of them because the scope holds nobody any more: a failure.
	src.(*ldapSource).d.UserFilter = "(objectClass=device)"
	if got, err := r.States(ctx, ids[:1]); err == nil {
		t.Fatalf("empty scope: %+v", got)
	}
}
