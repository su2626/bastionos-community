// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func ptr[T any](v T) *T { return &v }

func TestCursorRoundTrip(t *testing.T) {
	id := newID()
	got, err := DecodeCursor(EncodeCursor(id))
	if err != nil || got != id {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"", "!!", "AAAA", EncodeCursor(id) + "AA"} {
		if _, err := DecodeCursor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecodeCursor(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestPageLimit(t *testing.T) {
	for in, want := range map[int]int{-1: defaultLimit, 0: defaultLimit, 1: 1, maxLimit: maxLimit, maxLimit + 1: maxLimit} {
		if got := (Page{Limit: in}).limit(); got != want {
			t.Errorf("limit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestValidation(t *testing.T) {
	if _, ok := normalizeEmail("Alice <a@example.com>"); ok {
		t.Error("named address accepted")
	}
	if e, ok := normalizeEmail(" a@example.com "); !ok || e != "a@example.com" {
		t.Errorf("normalizeEmail = %q %v", e, ok)
	}
}

func TestMapError(t *testing.T) {
	cases := map[string]error{"23505": ErrConflict, "23503": ErrNotFound, "23514": ErrInvalid, "22001": ErrInvalid}
	for code, want := range cases {
		if got := mapError(&pgconn.PgError{Code: code, Message: "secret value"}); !errors.Is(got, want) {
			t.Errorf("%s: %v", code, got)
		}
	}
	got := mapError(&pgconn.PgError{Code: "42501", Message: "secret value"})
	if got == nil || got.Error() != "database error 42501" {
		t.Errorf("unmapped error leaks or is lost: %v", got)
	}
	if !errors.Is(mapError(pgx.ErrNoRows), ErrNotFound) {
		t.Error("ErrNoRows")
	}
}

// Integration tests below need BASTION_TEST_DATABASE_URL (see storetest).

func setup(t *testing.T) (*Store, *store.DB) {
	t.Helper()
	db := storetest.Migrated(t)
	return New(db), db
}

func mustOrg(t *testing.T, s *Store, slug string) uuid.UUID {
	t.Helper()
	o, err := s.CreateOrganization(t.Context(), slug, "Org "+slug)
	if err != nil {
		t.Fatalf("create org %s: %v", slug, err)
	}
	return o.ID
}

func mustMember(t *testing.T, s *Store, org uuid.UUID, name string) User {
	t.Helper()
	u, err := s.CreateMember(t.Context(), org, UserCreate{Username: name, DisplayName: name})
	if err != nil {
		t.Fatalf("create member %s: %v", name, err)
	}
	return u
}

func mustGroup(t *testing.T, s *Store, org uuid.UUID, name string) Group {
	t.Helper()
	g, err := s.CreateGroup(t.Context(), org, GroupCreate{Name: name})
	if err != nil {
		t.Fatalf("create group %s: %v", name, err)
	}
	return g
}

func TestOrganizations(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	o, err := s.CreateOrganization(ctx, "acme", "  Acme  ")
	if err != nil || o.DisplayName != "Acme" || o.Status != StatusActive || o.IsSystem {
		t.Fatalf("create: %+v %v", o, err)
	}
	if _, err := s.CreateOrganization(ctx, "acme", "Other"); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate slug: %v", err)
	}
	for _, slug := range []string{"Acme", "-acme", "acme-", ""} {
		if _, err := s.CreateOrganization(ctx, slug, "x"); !errors.Is(err, ErrInvalid) {
			t.Errorf("slug %q: %v", slug, err)
		}
	}
	if got, err := s.GetOrganizationBySlug(ctx, "acme"); err != nil || got.ID != o.ID {
		t.Errorf("by slug: %+v %v", got, err)
	}
	o, err = s.UpdateOrganization(ctx, o.ID, OrganizationUpdate{Status: ptr(StatusDisabled)})
	if err != nil || o.Status != StatusDisabled {
		t.Fatalf("disable: %+v %v", o, err)
	}
	if _, err := s.UpdateOrganization(ctx, store.SystemOrgID, OrganizationUpdate{Status: ptr(StatusDisabled)}); !errors.Is(err, ErrSystemOrganization) {
		t.Errorf("disable system org: %v", err)
	}
	sys, err := s.GetOrganization(ctx, store.SystemOrgID)
	if err != nil || !sys.IsSystem || sys.Status != StatusActive {
		t.Fatalf("system org: %+v %v", sys, err)
	}
	if _, err := s.GetOrganization(ctx, newID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown org: %v", err)
	}
	if _, err := s.UpdateOrganization(ctx, newID(), OrganizationUpdate{DisplayName: ptr("x")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update unknown org: %v", err)
	}
	disabled, _, err := s.ListOrganizations(ctx, Page{}, StatusDisabled)
	if err != nil || len(disabled) != 1 || disabled[0].ID != o.ID {
		t.Errorf("filter disabled: %+v %v", disabled, err)
	}
}

func TestInstallationOrganization(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	main, err := s.GetOrganizationBySlug(ctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.InstallationOrganization(ctx); err != nil || !ok || id != main.ID {
		t.Fatalf("fresh installation: %v %v %v", id, ok, err)
	}

	// A second active organization: none is the installation's any more.
	other := mustOrg(t, s, "customer")
	if _, ok, err := s.InstallationOrganization(ctx); err != nil || ok {
		t.Fatalf("two organizations: %v %v", ok, err)
	}
	// `main` disabled: the other organization never stands in for it.
	if _, err := s.UpdateOrganization(ctx, main.ID, OrganizationUpdate{Status: ptr(StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.InstallationOrganization(ctx); err != nil || ok {
		t.Fatalf("main disabled: %v %v", ok, err)
	}
	if _, err := s.UpdateOrganization(ctx, main.ID, OrganizationUpdate{Status: ptr(StatusActive)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateOrganization(ctx, other, OrganizationUpdate{Status: ptr(StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.InstallationOrganization(ctx); err != nil || !ok || id != main.ID {
		t.Fatalf("main alone again: %v %v %v", id, ok, err)
	}
	// `main` in use.
	mustMember(t, s, main.ID, "alice")
	if _, ok, err := s.InstallationOrganization(ctx); err != nil || ok {
		t.Fatalf("main with a member: %v %v", ok, err)
	}
}

func TestUsers(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	u, err := s.CreateUser(ctx, UserCreate{Username: " Alice ", DisplayName: "Alice", Email: "alice@example.com"})
	if err != nil || u.Username != "alice" || u.Email != "alice@example.com" {
		t.Fatalf("create: %+v %v", u, err)
	}
	if _, err := s.CreateUser(ctx, UserCreate{Username: "ALICE", DisplayName: "x"}); !errors.Is(err, ErrConflict) {
		t.Errorf("case-insensitive duplicate: %v", err)
	}
	invalid := []UserCreate{
		{Username: "bob", DisplayName: ""},
		{Username: "bob smith", DisplayName: "Bob"},
		{Username: "", DisplayName: "Bob"},
		{Username: "bob", DisplayName: "Bob", Email: "not an address"},
	}
	for _, c := range invalid {
		if _, err := s.CreateUser(ctx, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if got, err := s.GetUserByUsername(ctx, "ALICE"); err != nil || got.ID != u.ID {
		t.Errorf("by username: %+v %v", got, err)
	}
	if _, err := s.GetUserByUsername(ctx, "no such user!"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bad username: %v", err)
	}

	u, err = s.UpdateUser(ctx, u.ID, UserUpdate{Email: ptr("")})
	if err != nil || u.Email != "" || u.DisplayName != "Alice" {
		t.Errorf("clear email: %+v %v", u, err)
	}
	u, err = s.SetUserStatus(ctx, u.ID, StatusDisabled)
	if err != nil || u.Status != StatusDisabled || u.DisabledAt == nil {
		t.Fatalf("disable: %+v %v", u, err)
	}
	// An administrator's disable is stamped afresh even when the user is
	// already disabled: a directory or a SCIM provider that disabled the
	// user before no longer owns the deactivation (W3-REGREACTIVATE-01).
	first := *u.DisabledAt
	time.Sleep(2 * time.Millisecond)
	u, err = s.SetUserStatus(ctx, u.ID, StatusDisabled)
	if err != nil || u.DisabledAt == nil || !u.DisabledAt.After(first) {
		t.Errorf("disabling twice kept disabled_at: %v %v", u.DisabledAt, err)
	}
	u, err = s.SetUserStatus(ctx, u.ID, StatusActive)
	if err != nil || u.Status != StatusActive || u.DisabledAt != nil {
		t.Errorf("enable: %+v %v", u, err)
	}
	if _, err := s.SetUserStatus(ctx, newID(), StatusDisabled); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

// TestUserInSeveralOrganizations checks the ADR-0004 model: one account,
// member of several organizations, seen by each only through membership.
func TestUserInSeveralOrganizations(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	a, b, c := mustOrg(t, s, "org-a"), mustOrg(t, s, "org-b"), mustOrg(t, s, "org-c")
	alice := mustMember(t, s, a, "alice")
	for range 2 { // idempotent
		if err := s.AddMember(ctx, b, alice.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddMember(ctx, b, newID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	orgs, err := s.UserOrganizations(ctx, alice.ID)
	want := []uuid.UUID{a, b}
	slices.SortFunc(want, func(x, y uuid.UUID) int { return slices.Compare(x[:], y[:]) })
	if err != nil || !slices.Equal(orgs, want) {
		t.Errorf("organizations = %v %v, want %v", orgs, err, want)
	}
	if _, err := s.GetMember(ctx, c, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("non-member visible in org c: %v", err)
	}
	if got, err := s.GetMember(ctx, b, alice.ID); err != nil || got.ID != alice.ID {
		t.Errorf("member of b: %+v %v", got, err)
	}
	// A username is unique in the installation.
	if _, err := s.CreateMember(ctx, c, UserCreate{Username: "alice", DisplayName: "Other"}); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate username in another org: %v", err)
	}
	// Disabled organizations are not offered.
	if _, err := s.UpdateOrganization(ctx, b, OrganizationUpdate{Status: ptr(StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if orgs, err := s.UserOrganizations(ctx, alice.ID); err != nil || !slices.Equal(orgs, []uuid.UUID{a}) {
		t.Errorf("after disabling b: %v %v", orgs, err)
	}
	// Removing a membership keeps the user and their other memberships.
	ga := mustGroup(t, s, a, "Ops")
	if err := s.AddGroupMember(ctx, a, ga.ID, alice.ID, MembershipManual); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, a, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, a, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
	if ms, err := s.ListGroupMembers(ctx, a, ga.ID); err != nil || len(ms) != 0 {
		t.Errorf("group memberships survived removal from the organization: %+v %v", ms, err)
	}
	if _, err := s.GetUser(ctx, alice.ID); err != nil {
		t.Errorf("user deleted with membership: %v", err)
	}
}

func TestPagination(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	org := mustOrg(t, s, "acme")
	var want []uuid.UUID
	for _, n := range []string{"u1", "u2", "u3", "u4", "u5"} {
		want = append(want, mustMember(t, s, org, n).ID)
	}
	if _, err := s.CreateUser(ctx, UserCreate{Username: "outsider", DisplayName: "x"}); err != nil {
		t.Fatal(err)
	}
	var got []uuid.UUID
	p := Page{Limit: 2}
	for pages := 0; ; pages++ {
		if pages > 3 {
			t.Fatal("pagination does not terminate")
		}
		users, next, err := s.ListMembers(ctx, org, p, "", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			got = append(got, u.ID)
		}
		if next == "" {
			break
		}
		if p.After, err = DecodeCursor(next); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("pages = %v, want creation order %v", got, want)
	}
	all, _, err := s.ListUsers(ctx, Page{}, "", "")
	if err != nil || len(all) != 6 {
		t.Errorf("installation users: %d %v", len(all), err)
	}
	if _, _, err := s.ListMembers(ctx, org, Page{}, "deleted", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad status filter: %v", err)
	}
}

// TestGroupSearch: the search ignores case and accents, as the console's
// pickers do. Group names are plain ASCII, but people type accents.
func TestGroupSearch(t *testing.T) {
	s, _ := setup(t)
	org := mustOrg(t, s, "acme")
	mustGroup(t, s, org, "Equipe reseau")
	mustGroup(t, s, org, "Ops")
	for q, want := range map[string]string{"reseau": "Equipe reseau", "EQUIPE": "Equipe reseau", "équipe": "Equipe reseau", "RÉSEAU": "Equipe reseau", "op": "Ops", "zz": ""} {
		gs, _, err := s.ListGroups(t.Context(), org, Page{}, q)
		if err != nil || (want == "" && len(gs) != 0) || (want != "" && (len(gs) != 1 || gs[0].Name != want)) {
			t.Errorf("q=%s: %+v %v", q, gs, err)
		}
	}
}

func TestGroupsAndMemberships(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	org := mustOrg(t, s, "acme")
	alice, bob := mustMember(t, s, org, "alice"), mustMember(t, s, org, "bob")
	ops, dba := mustGroup(t, s, org, "Ops"), mustGroup(t, s, org, "DBA")
	if _, err := s.CreateGroup(ctx, org, GroupCreate{Name: "ops"}); !errors.Is(err, ErrConflict) {
		t.Errorf("case-insensitive group name: %v", err)
	}
	if _, err := s.UpdateGroup(ctx, org, dba.ID, GroupUpdate{Name: ptr("OPS")}); !errors.Is(err, ErrConflict) {
		t.Errorf("rename onto existing name: %v", err)
	}

	for range 2 { // idempotent
		if err := s.AddGroupMember(ctx, org, ops.ID, alice.ID, MembershipManual); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddGroupMember(ctx, org, ops.ID, alice.ID, MembershipDirectory); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, org, dba.ID, alice.ID, MembershipManual); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, org, ops.ID, bob.ID, MembershipManual); err != nil {
		t.Fatal(err)
	}
	outsider, err := s.CreateUser(ctx, UserCreate{Username: "outsider", DisplayName: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddGroupMember(ctx, org, ops.ID, outsider.ID, MembershipManual); !errors.Is(err, ErrNotFound) {
		t.Errorf("user outside the organization: %v", err)
	}
	if err := s.AddGroupMember(ctx, org, ops.ID, bob.ID, "sync"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad source: %v", err)
	}
	members, err := s.ListGroupMembers(ctx, org, ops.ID)
	if err != nil || len(members) != 3 {
		t.Fatalf("members: %+v %v", members, err)
	}

	// Removing the directory grant keeps the manual one.
	if err := s.RemoveGroupMember(ctx, org, ops.ID, alice.ID, MembershipDirectory); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveGroupMember(ctx, org, ops.ID, alice.ID, MembershipDirectory); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
	ms, err := s.UserGroupMemberships(ctx, org, alice.ID)
	if err != nil || len(ms) != 2 {
		t.Fatalf("alice memberships: %+v %v", ms, err)
	}

	assertGroups := func(user uuid.UUID, want ...uuid.UUID) {
		t.Helper()
		got, err := s.ActiveGroupIDs(ctx, org, user)
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(want, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
		if !slices.Equal(got, want) {
			t.Errorf("active groups = %v, want %v", got, want)
		}
	}
	assertGroups(alice.ID, ops.ID, dba.ID)
	if _, err := s.UpdateGroup(ctx, org, dba.ID, GroupUpdate{Status: ptr(StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	assertGroups(alice.ID, ops.ID)
	if _, err := s.SetUserStatus(ctx, alice.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	assertGroups(alice.ID)
	assertGroups(bob.ID, ops.ID)
}

// TestOrganizationIsolation checks that nothing of one organization can be
// read, changed or referenced from another, through the repository API.
func TestOrganizationIsolation(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	a, b := mustOrg(t, s, "org-a"), mustOrg(t, s, "org-b")
	ua, ga := mustMember(t, s, a, "alice"), mustGroup(t, s, a, "Ops")
	ub, gb := mustMember(t, s, b, "bob"), mustGroup(t, s, b, "Ops") // group names: unique per org only

	if _, err := s.GetMember(ctx, b, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("read member across orgs: %v", err)
	}
	if _, err := s.GetGroup(ctx, b, ga.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("read group across orgs: %v", err)
	}
	if _, err := s.UpdateGroup(ctx, b, ga.ID, GroupUpdate{Name: ptr("pwned")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update group across orgs: %v", err)
	}
	if err := s.RemoveMember(ctx, b, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove member across orgs: %v", err)
	}
	// Group memberships cannot mix organizations, in either position.
	for _, c := range []struct{ group, user uuid.UUID }{{ga.ID, ub.ID}, {gb.ID, ua.ID}, {ga.ID, ua.ID}} {
		if err := s.AddGroupMember(ctx, b, c.group, c.user, MembershipManual); !errors.Is(err, ErrNotFound) {
			t.Errorf("cross-org group membership %v: %v", c, err)
		}
	}
	if ms, err := s.UserGroupMemberships(ctx, b, ua.ID); err != nil || len(ms) != 0 {
		t.Errorf("memberships of a non-member: %+v %v", ms, err)
	}
	users, _, err := s.ListMembers(ctx, b, Page{}, "", "")
	if err != nil || len(users) != 1 || users[0].ID != ub.ID {
		t.Errorf("list in org b: %+v %v", users, err)
	}
	groups, _, err := s.ListGroups(ctx, b, Page{}, "")
	if err != nil || len(groups) != 1 || groups[0].ID != gb.ID {
		t.Errorf("groups in org b: %+v %v", groups, err)
	}
	if g, err := s.GetGroup(ctx, a, ga.ID); err != nil || g.Name != "Ops" {
		t.Errorf("org a group changed: %+v %v", g, err)
	}
	if _, err := s.GetMember(ctx, uuid.Nil, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("nil org: %v", err)
	}
}

// TestApplicationGrants checks the database refuses what the repository
// never does: deleting users or groups, changing immutable columns, moving
// rows between organizations, writing a row of another organization (RLS),
// and using the membership lookup policy to write.
func TestApplicationGrants(t *testing.T) {
	s, db := setup(t)
	ctx := t.Context()
	a, b := mustOrg(t, s, "org-a"), mustOrg(t, s, "org-b")
	u, g := mustMember(t, s, a, "alice"), mustGroup(t, s, a, "Ops")
	other, err := s.CreateUser(ctx, UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	id := func(x uuid.UUID) string { return "'" + x.String() + "'" }

	refused := []string{
		"DELETE FROM users WHERE id = " + id(u.ID),
		"UPDATE users SET username = 'mallory' WHERE id = " + id(u.ID),
		"DELETE FROM groups WHERE id = " + id(g.ID),
		"UPDATE groups SET org_id = " + id(b) + " WHERE id = " + id(g.ID),
		"UPDATE org_members SET org_id = " + id(b) + " WHERE user_id = " + id(u.ID),
		"INSERT INTO org_members (org_id, user_id) VALUES (" + id(b) + ", " + id(other.ID) + ")",
		"INSERT INTO groups (id, org_id, name) VALUES (" + id(newID()) + ", " + id(b) + ", 'Evil')",
	}
	for _, q := range refused {
		err := db.InOrg(ctx, a, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.WithoutCancel(ctx), q)
			return err
		})
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: got %v, want insufficient_privilege or RLS violation (42501)", q, err)
		}
	}

	// The lookup policy widens reads of one user's memberships only; it
	// cannot be used to write into another organization.
	err = db.InOrg(ctx, a, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.member_lookup', $1, true)", other.ID.String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO org_members (org_id, user_id) VALUES ($1, $2)", b, other.ID)
		return err
	})
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Errorf("insert through the lookup policy: %v", err)
	}
	err = db.InSystem(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM org_members").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("system scope sees %d memberships", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
