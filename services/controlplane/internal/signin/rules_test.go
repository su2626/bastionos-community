// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package signin

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestEvaluate(t *testing.T) {
	alice, bob, ops := uuid.New(), uuid.New(), uuid.New()
	office := netip.MustParsePrefix("10.0.0.0/8")
	monday := time.Date(2030, 1, 7, 9, 0, 0, 0, time.UTC) // a Monday
	hours := []access.Window{{Days: []time.Weekday{time.Monday}, Start: 8 * 60, End: 18 * 60}}
	rules := []Rule{
		{ID: uuid.New(), Name: "deny all", Status: "active", Priority: 100, AllUsers: true, Action: ActionDeny},
		{ID: uuid.New(), Name: "office hours", Status: "active", Priority: 10, Groups: []uuid.UUID{ops},
			SourceCIDRs: []netip.Prefix{office}, TimeZone: "UTC", Schedule: hours, Action: ActionAllow},
		{ID: uuid.New(), Name: "bob confirms", Status: "active", Priority: 20, Users: []uuid.UUID{bob}, Action: ActionReview,
			Reviewers: []uuid.UUID{alice}},
		{ID: uuid.New(), Name: "disabled", Status: "disabled", Priority: 1, AllUsers: true, Action: ActionAllow},
	}
	in := netip.MustParseAddr("10.1.1.1")
	cases := []struct {
		name string
		req  Request
		want string
		rule string
	}{
		{"ops at the office", Request{User: alice, Groups: map[uuid.UUID]bool{ops: true}, SourceIP: in, At: monday}, ActionAllow, "office hours"},
		{"ops in IPv4-mapped notation", Request{User: alice, Groups: map[uuid.UUID]bool{ops: true},
			SourceIP: netip.MustParseAddr("::ffff:10.1.1.1"), At: monday}, ActionAllow, "office hours"},
		{"ops at night", Request{User: alice, Groups: map[uuid.UUID]bool{ops: true}, SourceIP: in, At: monday.Add(12 * time.Hour)}, ActionDeny, "deny all"},
		{"ops from home", Request{User: alice, Groups: map[uuid.UUID]bool{ops: true}, SourceIP: netip.MustParseAddr("192.0.2.1"), At: monday}, ActionDeny, "deny all"},
		{"unknown address", Request{User: alice, Groups: map[uuid.UUID]bool{ops: true}, At: monday}, ActionDeny, "deny all"},
		{"disabled group", Request{User: alice, Groups: map[uuid.UUID]bool{ops: false}, SourceIP: in, At: monday}, ActionDeny, "deny all"},
		{"bob", Request{User: bob, SourceIP: in, At: monday}, ActionReview, "bob confirms"},
	}
	for _, c := range cases {
		d := Evaluate(rules, c.req)
		if d.Action != c.want || d.Rule == nil || d.Rule.Name != c.rule {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	if d := Evaluate(nil, Request{User: alice}); d.Action != ActionAllow || d.Rule != nil {
		t.Errorf("no rules: %+v", d)
	}
}

func TestNormalize(t *testing.T) {
	r := uuid.New()
	bad := []Input{
		{Name: "", AllUsers: true, Action: ActionAllow},
		{Name: "x", Action: ActionAllow},
		{Name: "x", AllUsers: true, Action: "maybe"},
		{Name: "x", AllUsers: true, Action: ActionReview},
		{Name: "x", AllUsers: true, Action: ActionDeny, Reviewers: []uuid.UUID{r}},
		{Name: "x", AllUsers: true, Action: ActionAllow, Priority: 1001},
		{Name: "x", AllUsers: true, Action: ActionAllow, Clients: []string{"rdp"}},
		{Name: "x", AllUsers: true, Action: ActionAllow, SourceCIDRs: []string{"nope"}},
		{Name: "x", AllUsers: true, Action: ActionAllow, TimeZone: "Mars/Olympus"},
		{Name: "x", AllUsers: true, Action: ActionReview, Reviewers: []uuid.UUID{r}, ReviewMinutes: 31},
	}
	for i, in := range bad {
		if _, err := in.normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad %d accepted", i)
		}
	}
	got, err := Input{Name: " x ", AllUsers: true, Users: []uuid.UUID{r}, Action: ActionAllow, SourceCIDRs: []string{"10.1.2.3/8"}}.normalize()
	if err != nil || got.Name != "x" || len(got.Users) != 0 || got.Priority != DefaultPriority || got.SourceCIDRs[0].String() != "10.0.0.0/8" ||
		got.TimeZone != "UTC" || got.Status != "active" {
		t.Fatalf("normalized: %+v %v", got, err)
	}
}

func TestStoreLockout(t *testing.T) {
	// One connection: rule writes and decisions must not take a second one.
	db := storetest.MigratedConns(t, 1)
	ctx := t.Context()
	s := New(db)
	people := iam.New(db)
	admin, err := people.CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	org, err := people.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := people.CreateMember(ctx, org.ID, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := people.CreateGroup(ctx, org.ID, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := people.AddGroupMember(ctx, org.ID, g.ID, alice.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	self := Self{User: admin.ID, Client: ClientConsole, SourceIP: netip.MustParseAddr("192.0.2.1")}

	// Denying everyone from where the administrator stands is refused.
	if _, err := s.Create(ctx, Input{Name: "deny", AllUsers: true, Action: ActionDeny}, admin, self); !errors.Is(err, ErrLockout) {
		t.Fatalf("lockout: %v", err)
	}
	allow, err := s.Create(ctx, Input{Name: "admins anywhere", Priority: 1, Users: []uuid.UUID{admin.ID}, Action: ActionAllow}, admin, self)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, Input{Name: "deny", AllUsers: true, Action: ActionDeny}, admin, self); err != nil {
		t.Fatalf("deny after the allow: %v", err)
	}
	if err := s.Delete(ctx, allow.ID, admin, self); !errors.Is(err, ErrLockout) {
		t.Fatalf("delete the allow: %v", err)
	}
	if _, err := s.Create(ctx, Input{Name: "DENY", AllUsers: true, Action: ActionDeny, Priority: 2}, admin, self); !errors.Is(err, ErrConflict) {
		t.Fatalf("same name: %v", err)
	}
	// Groups of an organization match through the user's memberships.
	if _, err := s.Create(ctx, Input{Name: "ops", Priority: 3, Groups: []uuid.UUID{g.ID}, Action: ActionAllow}, admin, self); err != nil {
		t.Fatal(err)
	}
	if d, err := s.Decide(ctx, alice.ID, ClientConsole, netip.MustParseAddr("192.0.2.9")); err != nil || d.Action != ActionAllow || d.Rule.Name != "ops" {
		t.Fatalf("alice: %+v %v", d, err)
	}
	if _, err := s.Create(ctx, Input{Name: "ghost", Groups: []uuid.UUID{uuid.New()}, Action: ActionAllow}, admin, self); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown group: %v", err)
	}
	names, err := s.GroupNames(ctx, []uuid.UUID{g.ID})
	if err != nil || names[g.ID].Name != "ops" || names[g.ID].OrgName != "Acme" {
		t.Fatalf("names: %+v %v", names, err)
	}
	rules, err := s.List(ctx)
	if err != nil || len(rules) != 3 || rules[0].Name != "admins anywhere" {
		t.Fatalf("list: %+v %v", rules, err)
	}
}
