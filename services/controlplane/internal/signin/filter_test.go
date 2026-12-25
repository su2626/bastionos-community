// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package signin

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

type filterEnv struct {
	t      *testing.T
	s      *Store
	db     *store.DB
	people *iam.Store
	admin  iam.User
	self   Self
}

func newFilterEnv(t *testing.T) *filterEnv {
	t.Helper()
	// One connection: binding must not take a second one.
	db := storetest.MigratedConns(t, 1)
	e := &filterEnv{t: t, s: New(db), db: db, people: iam.New(db)}
	var err error
	if e.admin, err = e.people.CreateMember(t.Context(), store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"}); err != nil {
		t.Fatal(err)
	}
	e.self = Self{User: e.admin.ID, Client: ClientConsole, SourceIP: netip.MustParseAddr("192.0.2.1")}
	return e
}

func (e *filterEnv) org(slug string) uuid.UUID {
	e.t.Helper()
	o, err := e.people.CreateOrganization(e.t.Context(), slug, slug)
	if err != nil {
		e.t.Fatal(err)
	}
	return o.ID
}

// member creates a user of org in its group, creating the group if needed.
func (e *filterEnv) member(org uuid.UUID, name, group string) uuid.UUID {
	e.t.Helper()
	ctx := e.t.Context()
	u, err := e.people.CreateMember(ctx, org, iam.UserCreate{Username: name, DisplayName: name})
	if err != nil {
		e.t.Fatal(err)
	}
	if group != "" {
		g, err := e.people.CreateGroup(ctx, org, iam.GroupCreate{Name: group})
		if err != nil {
			e.t.Fatal(err)
		}
		if err := e.people.AddGroupMember(ctx, org, g.ID, u.ID, "manual"); err != nil {
			e.t.Fatal(err)
		}
	}
	return u.ID
}

// stored writes a rule as the versions before did: a group by its name.
func (e *filterEnv) stored(priority int, action, filter string) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	err := e.db.InSystem(e.t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(e.t.Context(), `INSERT INTO sign_in_rules (id, name, description, status, priority, all_users, users, groups, clients,
				source_cidrs, time_zone, schedule, action, reviewers, review_minutes, created_at, updated_at, user_filter, source_ranges)
			VALUES ($1, $2, '', 'active', $3, $4, '{}', '{}', '{}', '{}', 'UTC', '[]', $5, '{}', 5, now(), now(), $6, '{}')`,
			id, id.String(), priority, filter == "[]", action, []byte(filter))
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *filterEnv) decides(who string, user uuid.UUID, want string) {
	e.t.Helper()
	d, err := e.s.Decide(e.t.Context(), user, ClientConsole, netip.MustParseAddr("192.0.2.9"))
	if err != nil || d.Action != want {
		e.t.Errorf("%s: %s, want %s (%v)", who, d.Action, want, err)
	}
}

// A rule stored with a group's name means the group that had this name:
// one created later in another organization changes nothing.
func TestStoredGroupNameMeansOneGroup(t *testing.T) {
	e := newFilterEnv(t)
	acme, other := e.org("acme"), e.org("other")
	alice := e.member(acme, "alice", "vpn")
	e.stored(10, ActionAllow, `[{"attr":"group","op":"equals","values":["VPN"]}]`)
	e.stored(100, ActionDeny, `[]`)
	e.decides("alice", alice, ActionAllow)
	bob := e.member(other, "bob", "vpn")
	e.decides("a namesake group", bob, ActionDeny)
	e.decides("alice after it", alice, ActionAllow)
}

// What the rules stored before decide does not change when they are
// bound; those without one sure organization are to confirm.
func TestStoredGroupNamesKeepTheirDecisions(t *testing.T) {
	const deny, allow = ActionDeny, ActionAllow
	filter := func(op, v string) string { return `[{"attr":"group","op":"` + op + `","values":["` + v + `"]}]` }
	for name, c := range map[string]struct {
		action, filter          string
		alice, bob, carol, late string // acme/vpn, other/vpn, no group, then late/<v>
		orgs                    int
		confirm                 bool
	}{
		"allow, one organization":      {allow, filter("equals", "solo"), deny, deny, deny, deny, 1, false},
		"allow, two organizations":     {allow, filter("equals", "vpn"), allow, allow, deny, deny, 2, true},
		"deny, two organizations":      {deny, filter("equals", "vpn"), deny, deny, allow, allow, 2, true},
		"allow, a pattern":             {allow, filter("starts_with", "vp"), allow, allow, deny, deny, 2, true},
		"allow, no such group":         {allow, filter("equals", "gone"), deny, deny, deny, deny, 0, true},
		"deny, no such group":          {deny, filter("equals", "gone"), allow, allow, allow, deny, 0, true},
		"allow all but no such group":  {allow, filter("not_equals", "gone"), allow, allow, allow, deny, 0, true},
		"deny all but no such group":   {deny, filter("not_equals", "gone"), deny, deny, deny, deny, 0, true},
		"deny all but a group of two":  {deny, filter("not_equals", "vpn"), allow, allow, deny, deny, 2, true},
		"allow all but a group of two": {allow, filter("not_equals", "vpn"), deny, deny, allow, allow, 2, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newFilterEnv(t)
			acme, other, late := e.org("acme"), e.org("other"), e.org("late")
			alice, bob, carol := e.member(acme, "alice", "vpn"), e.member(other, "bob", "vpn"), e.member(acme, "carol", "")
			e.member(acme, "sam", "solo")
			id := e.stored(10, c.action, c.filter)
			if c.action == allow {
				e.stored(100, deny, "[]")
			}
			r, err := e.s.Get(t.Context(), id)
			if err != nil || len(r.UserFilter) != 1 || len(r.UserFilter[0].Organizations) != c.orgs || r.UserFilter.ToConfirm() != c.confirm || r.Version != 2 {
				t.Fatalf("bound: %+v %v", r.UserFilter, err)
			}
			e.decides("alice", alice, c.alice)
			e.decides("bob", bob, c.bob)
			e.decides("carol", carol, c.carol)
			group := "vpn"
			if c.orgs == 0 {
				group = "gone"
			}
			e.decides("a later namesake", e.member(late, "lea", group), c.late)
		})
	}
}

// A rule written now says whose group it means, and saving a rule to
// confirm settles it.
func TestGroupConditionNamesOrganizations(t *testing.T) {
	e := newFilterEnv(t)
	ctx := t.Context()
	acme, other := e.org("acme"), e.org("other")
	alice, bob := e.member(acme, "alice", "vpn"), e.member(other, "bob", "vpn")
	group := access.Condition{Attr: access.AttrGroup, Op: access.OpEquals, Values: []string{"vpn"}}
	name := access.Condition{Attr: access.AttrUsername, Op: access.OpEquals, Values: []string{"alice"}}
	in := func(c access.Condition, orgs ...uuid.UUID) Input {
		return Input{Name: "vpn", Action: ActionDeny, UserFilter: Filter{{Condition: c, Organizations: orgs, ToConfirm: true}}}
	}
	for what, bad := range map[string]Input{"no organization": in(group), "an unknown one": in(group, uuid.New()),
		"one twice": in(group, acme, acme), "one on a name": in(name, acme)} {
		if _, err := e.s.Create(ctx, bad, e.admin, e.self); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	r, err := e.s.Create(ctx, in(group, acme), e.admin, e.self)
	if err != nil || r.UserFilter.ToConfirm() || r.Version != 1 {
		t.Fatalf("created: %+v %v", r, err)
	}
	e.decides("alice", alice, ActionDeny)
	e.decides("bob", bob, ActionAllow)

	id := e.stored(20, ActionDeny, `[{"attr":"group","op":"equals","values":["vpn"]}]`)
	e.decides("bob, to confirm", bob, ActionDeny)
	fixed := in(group, acme)
	fixed.Name = "confirmed"
	if r, err = e.s.Update(ctx, id, 2, fixed, e.admin, e.self); err != nil || r.UserFilter.ToConfirm() {
		t.Fatalf("confirmed: %+v %v", r, err)
	}
	e.decides("bob, confirmed", bob, ActionAllow)
}
