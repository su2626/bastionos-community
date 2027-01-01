// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// API tokens (EP-IAM-07, ADR-0141) act as their user, never beyond: a
// request made with one holds its user's permissions narrowed to the
// token's scope. Permissions applies the scope carried by the context.

// TokenScope narrows what a request made with an API token may do.
type TokenScope struct {
	// User is the token's user: only their own permissions are narrowed,
	// so that a check made about another user is not affected.
	User uuid.UUID
	// All keeps every permission of the user (preset "full").
	All bool
	// Permissions are what the token may use, when not All.
	Permissions []Permission
	// Org, when set, is the only organization the token may act in.
	Org uuid.UUID
}

type scopeKey struct{}

// WithTokenScope returns ctx carrying the scope of the request's token.
func WithTokenScope(ctx context.Context, s TokenScope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

// TokenScopeFrom returns the scope carried by ctx, if any.
func TokenScopeFrom(ctx context.Context) (TokenScope, bool) {
	s, ok := ctx.Value(scopeKey{}).(TokenScope)
	return s, ok
}

// narrow applies the scope of ctx to set, the permissions of user in org.
func narrow(ctx context.Context, org, user uuid.UUID, set Set) Set {
	s, ok := TokenScopeFrom(ctx)
	if !ok || s.User != user {
		return set
	}
	if s.Org != uuid.Nil && s.Org != org {
		return Set{}
	}
	out := Set{}
	for p := range set {
		// A token limited to one organization never acts on the
		// installation, even when that organization is the system one
		// (installation permissions are bound there).
		if s.Org != uuid.Nil && strings.HasPrefix(string(p), "installation:") {
			continue
		}
		if slices.Contains(notForTokens, p) {
			continue
		}
		if s.All {
			out[p] = struct{}{}
			continue
		}
		// Membership (organization:read) comes with any token: without it
		// the token could not even see the organization it works in.
		if slices.Contains(s.Permissions, p) || slices.Contains(memberPerms, p) {
			out[p] = struct{}{}
		}
	}
	return out
}

// PresetFull keeps all of the user's permissions; PresetCustom is a list
// chosen permission by permission.
const (
	PresetFull   = "full"
	PresetCustom = "custom"
)

// TokenPreset is a ready-made set of permissions for a precise task.
type TokenPreset struct {
	Name        string
	Permissions []Permission
}

// TokenPresets lists the ready-made scopes, in the order the console shows
// them; "full" and "custom" are not in it.
func TokenPresets() []TokenPreset {
	return []TokenPreset{
		{"read_only", readPermissions()},
		{"inventory_read", []Permission{OrgRead, AssetsRead, AccountsRead}},
		{"inventory_manage", []Permission{OrgRead, AssetsRead, AssetsWrite, AssetsDisable, AccountsRead, AccountsWrite, SecretsWrite}},
		{"audit_read", []Permission{OrgRead, AuditRead, SessionsRead, RecordingsRead, InstallAuditRead, InstallAuditExportRead}},
		{"identities_manage", []Permission{OrgRead, MembersRead, MembersWrite, GroupsRead, GroupsWrite,
			InstallOrgsRead, InstallUsersRead, InstallUsersWrite}},
		{"access_manage", []Permission{OrgRead, MembersRead, GroupsRead, AssetsRead, AccountsRead, PoliciesRead, PoliciesWrite,
			AccessRequestsRead}},
		{"monitoring", []Permission{OrgRead, SessionsRead, InstallOperationsRead, InstallAlertsRead}},
	}
}

// TokenPresetPermissions returns the permissions of a ready-made scope.
func TokenPresetPermissions(name string) ([]Permission, bool) {
	for _, p := range TokenPresets() {
		if p.Name == name {
			return slices.Clone(p.Permissions), true
		}
	}
	return nil, false
}

// notForTokens are permissions no API token ever holds, even `full`:
// exporting the accounts' secrets stays a console act, with a second
// factor asked again (ADR-0132), and so does joining hosts to the
// installation, which hands them every shared secret (ADR-0144), and
// erasing sessions and recordings, which nothing brings back (ADR-0164).
var notForTokens = []Permission{SecretsExport, InstallHAManage, HistoryErase}

// AllPermissions lists every permission a token may hold, organization
// then installation.
func AllPermissions() []Permission {
	seen := map[Permission]bool{}
	for _, p := range notForTokens {
		seen[p] = true
	}
	var out []Permission
	add := func(ps []Permission) {
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	add(rolePerms[RoleOrgAdmin])
	for _, r := range Roles() {
		add(rolePerms[r])
	}
	add(systemRolePerms[RoleOrgAdmin])
	for _, r := range Roles() {
		add(systemRolePerms[r])
	}
	return out
}

// KnownPermission reports whether p is a permission of BastionOS.
func KnownPermission(p Permission) bool { return slices.Contains(AllPermissions(), p) }

func readPermissions() []Permission {
	var out []Permission
	for _, p := range AllPermissions() {
		if strings.HasSuffix(string(p), ":read") {
			out = append(out, p)
		}
	}
	return out
}
