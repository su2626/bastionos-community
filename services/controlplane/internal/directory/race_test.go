// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestNormDNKeepsEscapes(t *testing.T) {
	if a, b := normDN(`cn=a\,ou=b,dc=x`), normDN(`cn=a,ou=b,dc=x`); a == b {
		t.Errorf("an escaped comma reads as a separator: both %q", a)
	}
	if a, b := normDN(`CN=John Doe, OU=People,DC=Corp`), normDN(`cn=john doe,ou=people,dc=corp`); a != b {
		t.Errorf("case and spaces: %q != %q", a, b)
	}
	if a, b := normDN(`cn=a\2Cb,dc=x`), normDN(`cn=a\,b,dc=x`); a != b {
		t.Errorf("two spellings of one escape: %q != %q", a, b)
	}
}

// funcSource answers Fetch with a function, to act in the middle of a run.
type funcSource func(context.Context) (Snapshot, error)

func (f funcSource) Fetch(ctx context.Context) (Snapshot, error) { return f(ctx) }
func (funcSource) Close() error                                  { return nil }

func newFakeDirectory(t *testing.T) (*Store, uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	db := storetest.Migrated(t)
	tag := strings.ReplaceAll(uuid.NewString()[:6], "-", "")
	org, err := iam.New(db).CreateOrganization(ctx, "race-"+tag, "Race "+tag)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	s.Vault = &memVault{}
	d, err := s.Create(ctx, org.ID, FlavorOpenLDAP, Config{
		Name: ptr("Fake"), URL: ptr("ldaps://ldap.invalid"), BindDN: ptr("cn=a"), UserBaseDN: ptr("dc=x"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBindSecret(ctx, org.ID, d.ID, "pw"); err != nil {
		t.Fatal(err)
	}
	return s, org.ID, d.ID
}

// A run overtaken between its fetch and its apply must not apply its older
// snapshot over the newer run's.
func TestSyncOvertakenRunIsRefused(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	old := Snapshot{Users: []Entry{{ExternalID: "e-1", DN: "uid=old,dc=x", Username: "old"}}}
	fresh := Snapshot{Users: []Entry{{ExternalID: "e-2", DN: "uid=fresh,dc=x", Username: "fresh"}}}
	calls := 0
	s.Dial = func(context.Context, Directory, string) (Source, error) {
		calls++
		if calls > 1 {
			return funcSource(func(context.Context) (Snapshot, error) { return fresh, nil }), nil
		}
		return funcSource(func(ctx context.Context) (Snapshot, error) {
			// While this run reads, another one runs to its end.
			if run, err := s.Sync(ctx, org, id, Options{}); err != nil || run.Status != RunOK {
				t.Errorf("inner run = %+v %v", run, err)
			}
			return old, nil
		}), nil
	}
	if _, err := s.Sync(ctx, org, id, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("overtaken run: %v, want ErrBusy", err)
	}
	ids := iam.New(s.db)
	if _, err := ids.GetUserByUsername(ctx, "old"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("the older snapshot was applied: %v", err)
	}
	if _, err := ids.GetUserByUsername(ctx, "fresh"); err != nil {
		t.Errorf("the newer run: %v", err)
	}
	// A preview is not refused: it changes nothing.
	calls = 1
	if run, err := s.Sync(ctx, org, id, Options{DryRun: true}); err != nil || run.Status != RunOK {
		t.Errorf("preview = %+v %v", run, err)
	}
}

// A run whose reading used up its context is still recorded.
func TestSyncRecordsAFetchThatRanOutOfTime(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.Dial = func(context.Context, Directory, string) (Source, error) {
		return funcSource(func(ctx context.Context) (Snapshot, error) {
			cancel()
			<-ctx.Done()
			return Snapshot{}, context.DeadlineExceeded
		}), nil
	}
	run, err := s.Sync(ctx, org, id, Options{})
	if err != nil || run.Status != RunFailed || !strings.HasPrefix(run.Error, "TIMEOUT:") {
		t.Fatalf("run = %+v %v", run, err)
	}
	d, err := s.Get(t.Context(), org, id)
	if err != nil || d.LastRunAt == nil || !strings.HasPrefix(d.LastError, "TIMEOUT:") {
		t.Fatalf("directory = %+v %v", d, err)
	}
}

// An administrator's deactivation holds against the synchronization: a
// user the sync once disabled, enabled again and later disabled by an
// administrator stays disabled while the directory still has them
// enabled; a user the sync disabled comes back when the directory enables
// them again (PT3-DIRSYNC-01).
func TestSyncKeepsAnAdministratorsDeactivation(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	ids := iam.New(s.db)
	run := func(disabled bool) Run {
		t.Helper()
		s.Dial = func(context.Context, Directory, string) (Source, error) {
			return funcSource(func(context.Context) (Snapshot, error) {
				return Snapshot{Users: []Entry{{ExternalID: "e-u", DN: "uid=u,dc=x", Username: "u", Disabled: disabled}}}, nil
			}), nil
		}
		r, err := s.Sync(ctx, org, id, Options{})
		if err != nil || r.Status != RunOK {
			t.Fatalf("sync: %+v %v", r, err)
		}
		return r
	}
	status := func(u uuid.UUID) string {
		t.Helper()
		got, err := ids.GetUser(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		return got.Status
	}
	run(false)
	u, err := ids.GetUserByUsername(ctx, "u")
	if err != nil {
		t.Fatal(err)
	}
	// The sync's own deactivation is the sync's to lift.
	run(true)
	if r := run(false); r.Counts.Enabled != 1 || status(u.ID) != iam.StatusActive {
		t.Fatalf("sync did not enable its own deactivation: %+v %s", r.Counts, status(u.ID))
	}
	// Disabled by the sync, enabled by an administrator, then disabled by
	// an administrator for cause.
	run(true)
	if _, err := ids.SetUserStatus(ctx, u.ID, iam.StatusActive); err != nil {
		t.Fatal(err)
	}
	if _, err := ids.SetUserStatus(ctx, u.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if r := run(false); r.Counts.Enabled != 0 || status(u.ID) != iam.StatusDisabled {
		t.Fatalf("an administrator's deactivation was lifted: %+v %s", r.Counts, status(u.ID))
	}
	// Disabled by the sync, then disabled again by an administrator while
	// still disabled: the administrator now owns it (W3-REGREACTIVATE-01).
	if _, err := ids.SetUserStatus(ctx, u.ID, iam.StatusActive); err != nil {
		t.Fatal(err)
	}
	run(false)
	run(true)
	if _, err := ids.SetUserStatus(ctx, u.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if r := run(false); r.Counts.Enabled != 0 || status(u.ID) != iam.StatusDisabled {
		t.Fatalf("an administrator's deactivation of a synced-disabled user was lifted: %+v %s", r.Counts, status(u.ID))
	}
}
