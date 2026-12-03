// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

func TestScope(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	if !Everyone.Covers(a) || Everyone.Within() != nil {
		t.Error("everyone")
	}
	s := Scope{Users: []uuid.UUID{a}}
	if !s.Covers(a) || s.Covers(b) {
		t.Error("covers")
	}
	if w := (Scope{}).Within(); w == nil || len(w) != 0 {
		t.Errorf("an empty scope narrows to nobody, not everyone: %v", w)
	}
}

func (f fixture) scope(t *testing.T, u iam.User) Scope {
	t.Helper()
	s, err := f.authz.Oversight(t.Context(), f.org, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func names(t *testing.T, s Scope, people ...iam.User) []string {
	t.Helper()
	var out []string
	for _, p := range people {
		if s.Covers(p.ID) {
			out = append(out, p.Username)
		}
	}
	return out
}

func TestOversight(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	// head oversees lead; lead oversees the ops group (ann, bob) and the
	// user carl; dan is outside; leads (a group with lead2) oversee dan.
	head, lead, lead2 := f.member(t, f.org, "head"), f.member(t, f.org, "lead"), f.member(t, f.org, "lead2")
	ann, bob, carl, dan := f.member(t, f.org, "ann"), f.member(t, f.org, "bob"), f.member(t, f.org, "carl"), f.member(t, f.org, "dan")
	everyone := []iam.User{head, lead, lead2, ann, bob, carl, dan}
	ops, err := f.iam.CreateGroup(ctx, f.org, iam.GroupCreate{Name: "Ops"})
	if err != nil {
		t.Fatal(err)
	}
	leads, err := f.iam.CreateGroup(ctx, f.org, iam.GroupCreate{Name: "Leads"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct{ g, u uuid.UUID }{{ops.ID, ann.ID}, {ops.ID, bob.ID}, {leads.ID, lead2.ID}} {
		if err := f.iam.AddGroupMember(ctx, f.org, m.g, m.u, iam.MembershipManual); err != nil {
			t.Fatal(err)
		}
	}
	link := func(l SupervisionLink) SupervisionLink {
		t.Helper()
		out, err := f.authz.storeLink(ctx, f.org, l, head.ID)
		if err != nil {
			t.Fatalf("%+v: %v", l, err)
		}
		return out
	}
	// Nobody linked: oneself only.
	if got := names(t, f.scope(t, lead), everyone...); !slices.Equal(got, []string{"lead"}) {
		t.Errorf("no link: %v", got)
	}
	toLead := link(SupervisionLink{SupervisorUser: head.ID, User: lead.ID})
	link(SupervisionLink{SupervisorUser: lead.ID, Group: ops.ID})
	link(SupervisionLink{SupervisorUser: lead.ID, User: carl.ID})
	toDan := link(SupervisionLink{SupervisorGroup: leads.ID, User: dan.ID})
	if toLead.SupervisorName != "head" || toLead.TargetName != "lead" {
		t.Errorf("names: %+v", toLead)
	}

	if got := names(t, f.scope(t, lead), everyone...); !slices.Equal(got, []string{"lead", "ann", "bob", "carl"}) {
		t.Errorf("lead: %v", got)
	}
	// Transitive: head sees lead and everyone below.
	if got := names(t, f.scope(t, head), everyone...); !slices.Equal(got, []string{"head", "lead", "ann", "bob", "carl"}) {
		t.Errorf("head: %v", got)
	}
	// A group of supervisors: each member oversees the target.
	if got := names(t, f.scope(t, lead2), everyone...); !slices.Equal(got, []string{"lead2", "dan"}) {
		t.Errorf("lead2: %v", got)
	}
	if got := names(t, f.scope(t, ann), everyone...); !slices.Equal(got, []string{"ann"}) {
		t.Errorf("ann: %v", got)
	}
	// Overseeing a group of supervisors reaches what they oversee.
	link(SupervisionLink{SupervisorUser: head.ID, Group: leads.ID})
	if got := names(t, f.scope(t, head), everyone...); !slices.Equal(got, []string{"head", "lead", "lead2", "ann", "bob", "carl", "dan"}) {
		t.Errorf("head over the leads: %v", got)
	}
	// A cycle ends.
	link(SupervisionLink{SupervisorUser: carl.ID, User: head.ID})
	if got := names(t, f.scope(t, carl), everyone...); len(got) != len(everyone) {
		t.Errorf("cycle: %v", got)
	}
	// A disabled group neither supervises nor is overseen.
	if _, err := f.iam.UpdateGroup(ctx, f.org, ops.ID, iam.GroupUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	// (lead reaches carl, who now oversees head, who oversees the leads.)
	if got := names(t, f.scope(t, lead), everyone...); !slices.Equal(got, []string{"head", "lead", "lead2", "carl", "dan"}) {
		t.Errorf("disabled group: %v", got)
	}
	if err := f.authz.RemoveSupervisionLink(ctx, f.org, toDan.ID); err != nil {
		t.Fatal(err)
	}
	if got := names(t, f.scope(t, lead2), everyone...); !slices.Equal(got, []string{"lead2"}) {
		t.Errorf("removed link: %v", got)
	}
	// The whole organization, through a link or an organization-wide role.
	link(SupervisionLink{SupervisorUser: dan.ID, WholeOrg: true})
	if s := f.scope(t, dan); !s.All {
		t.Errorf("whole organization: %+v", s)
	}
	if s := f.scope(t, ann); s.All {
		t.Errorf("leak: %+v", s)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgAuditor, ann.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if s := f.scope(t, ann); !s.All {
		t.Errorf("auditor: %+v", s)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgSupervisor, bob.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if s := f.scope(t, bob); s.All {
		t.Errorf("a supervisor is scoped: %+v", s)
	}

	// Listing and searching.
	list, more, err := f.authz.ListSupervisionLinks(ctx, f.org, LinkFilter{Subject: lead.ID}, uuid.Nil, 50)
	if err != nil || more || len(list) != 3 {
		t.Errorf("by subject: %d %v %v", len(list), more, err)
	}
	list, _, err = f.authz.ListSupervisionLinks(ctx, f.org, LinkFilter{Query: "LEADS"}, uuid.Nil, 50)
	if err != nil || len(list) != 1 || list[0].Group != leads.ID {
		t.Errorf("by name: %+v %v", list, err)
	}
	page, more, err := f.authz.ListSupervisionLinks(ctx, f.org, LinkFilter{}, uuid.Nil, 2)
	if err != nil || !more || len(page) != 2 {
		t.Fatalf("page: %d %v %v", len(page), more, err)
	}
	rest, _, err := f.authz.ListSupervisionLinks(ctx, f.org, LinkFilter{}, page[1].ID, 50)
	if err != nil || len(rest) != 4 {
		t.Errorf("next page: %d %v", len(rest), err)
	}
	users, more, total, err := f.authz.Overseen(ctx, f.org, f.scope(t, lead), "", "", 2)
	if err != nil || !more || total != 4 || len(users) != 2 || users[0].Username != "carl" || users[1].Username != "head" {
		// carl, head, lead, lead2: ops is disabled and dan's link is gone.
		t.Errorf("overseen: %+v %v %d %v", users, more, total, err)
	}
}
