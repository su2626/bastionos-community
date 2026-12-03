// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestRoleDefinitions(t *testing.T) {
	for _, r := range Roles() {
		perms := RolePermissions(r, false)
		for _, p := range perms {
			if len(p) > 13 && p[:13] == "installation:" {
				t.Errorf("%s grants %s outside the system organization", r, p)
			}
		}
		if !ValidRole(r) {
			t.Errorf("%s invalid", r)
		}
	}
	// The auditor never writes.
	for _, p := range RolePermissions(RoleOrgAuditor, true) {
		switch p {
		case OrgUpdate, MembersWrite, GroupsWrite, RolesWrite, InstallOrgsWrite, InstallUsersWrite:
			t.Errorf("auditor holds %s", p)
		}
	}
	if ValidRole("root") {
		t.Error("unknown role accepted")
	}
}

type fixture struct {
	authz *Service
	iam   *iam.Store
	org   uuid.UUID
}

func setup(t *testing.T) fixture {
	t.Helper()
	db := storetest.Migrated(t)
	f := fixture{authz: New(db), iam: iam.New(db)}
	o, err := f.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	f.org = o.ID
	return f
}

func (f fixture) member(t *testing.T, org uuid.UUID, name string) iam.User {
	t.Helper()
	u, err := f.iam.CreateMember(t.Context(), org, iam.UserCreate{Username: name, DisplayName: name})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f fixture) perms(t *testing.T, org uuid.UUID, u iam.User) Set {
	t.Helper()
	set, err := f.authz.Permissions(t.Context(), org, u)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestPermissions(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	alice, bob := f.member(t, f.org, "alice"), f.member(t, f.org, "bob")
	outsider, err := f.iam.CreateUser(ctx, iam.UserCreate{Username: "eve", DisplayName: "Eve"})
	if err != nil {
		t.Fatal(err)
	}

	if s := f.perms(t, f.org, bob); !s.Has(OrgRead) || s.Has(MembersRead) {
		t.Errorf("plain member: %v", s)
	}
	if s := f.perms(t, f.org, outsider); len(s) != 0 {
		t.Errorf("non-member: %v", s)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgAdmin, alice.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, f.org, alice); !s.Has(RolesWrite) || s.Has(InstallOrgsWrite) {
		t.Errorf("org admin outside the system org: %v", s)
	}
	// Through a group, only while the group is active.
	g, err := f.iam.CreateGroup(ctx, f.org, iam.GroupCreate{Name: "Auditors"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.iam.AddGroupMember(ctx, f.org, g.ID, bob.ID, iam.MembershipManual); err != nil {
		t.Fatal(err)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgAuditor, uuid.Nil, g.ID, alice.ID); err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, f.org, bob); !s.Has(MembersRead) || s.Has(MembersWrite) {
		t.Errorf("auditor through group: %v", s)
	}
	if _, err := f.iam.UpdateGroup(ctx, f.org, g.ID, iam.GroupUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, f.org, bob); s.Has(MembersRead) {
		t.Errorf("disabled group still grants: %v", s)
	}
	// A disabled user and a disabled organization hold nothing.
	disabled := alice
	disabled.Status = iam.StatusDisabled
	if s := f.perms(t, f.org, disabled); len(s) != 0 {
		t.Errorf("disabled user: %v", s)
	}
	if _, err := f.iam.UpdateOrganization(ctx, f.org, iam.OrganizationUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, f.org, alice); len(s) != 0 {
		t.Errorf("disabled organization: %v", s)
	}
	// Removing a member removes their bindings.
	if _, err := f.iam.UpdateOrganization(ctx, f.org, iam.OrganizationUpdate{Status: ptr(iam.StatusActive)}); err != nil {
		t.Fatal(err)
	}
	if err := f.iam.RemoveMember(ctx, f.org, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.iam.AddMember(ctx, f.org, alice.ID); err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, f.org, alice); s.Has(RolesWrite) {
		t.Errorf("binding survived removal from the organization: %v", s)
	}
}

func TestBindingsStayInTheirOrganization(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	other, err := f.iam.CreateOrganization(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	alice := f.member(t, f.org, "alice")
	g, err := f.iam.CreateGroup(ctx, other.ID, iam.GroupCreate{Name: "Ops"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.authz.Bind(ctx, other.ID, RoleOrgAdmin, alice.ID, uuid.Nil, uuid.Nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("binding a non-member: %v", err)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgAdmin, uuid.Nil, g.ID, uuid.Nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("binding a group of another organization: %v", err)
	}
	for _, c := range []struct {
		role        Role
		user, group uuid.UUID
	}{{"root", alice.ID, uuid.Nil}, {RoleOrgAdmin, uuid.Nil, uuid.Nil}, {RoleOrgAdmin, alice.ID, g.ID}} {
		if _, err := f.authz.Bind(ctx, f.org, c.role, c.user, c.group, uuid.Nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	b, err := f.authz.Bind(ctx, f.org, RoleOrgAdmin, alice.ID, uuid.Nil, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.authz.Bind(ctx, f.org, RoleOrgAdmin, alice.ID, uuid.Nil, uuid.Nil); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate: %v", err)
	}
	if err := f.authz.Unbind(ctx, other.ID, b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbind from another organization: %v", err)
	}
	if list, err := f.authz.Bindings(ctx, other.ID); err != nil || len(list) != 0 {
		t.Errorf("bindings visible from another organization: %v %v", list, err)
	}
	if list, err := f.authz.Bindings(ctx, f.org); err != nil || len(list) != 1 || list[0].UserID != alice.ID {
		t.Errorf("bindings: %+v %v", list, err)
	}
}

func TestSystemOrganization(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	root := f.member(t, store.SystemOrgID, "root")
	b, err := f.authz.Bind(ctx, store.SystemOrgID, RoleOrgAdmin, root.ID, uuid.Nil, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := f.perms(t, store.SystemOrgID, root); !s.Has(InstallOrgsWrite) || !s.Has(InstallUsersWrite) {
		t.Errorf("installation admin: %v", s)
	}
	// Installation permissions do not leak into other organizations.
	if s := f.perms(t, f.org, root); len(s) != 0 {
		t.Errorf("installation admin in another organization: %v", s)
	}
	// The last system administrator cannot be unbound.
	if err := f.authz.Unbind(ctx, store.SystemOrgID, b.ID); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("last admin: %v", err)
	}
	second := f.member(t, store.SystemOrgID, "second")
	if _, err := f.authz.Bind(ctx, store.SystemOrgID, RoleOrgAdmin, second.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if err := f.authz.Unbind(ctx, store.SystemOrgID, b.ID); err != nil {
		t.Errorf("unbind with another admin left: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }
