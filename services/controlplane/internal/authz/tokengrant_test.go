// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestTokenMayBind(t *testing.T) {
	user := uuid.New()
	org := uuid.New()
	admin := Set{}
	for _, p := range RolePermissions(RoleOrgAdmin, true) {
		admin[p] = struct{}{}
	}
	session := context.Background()
	full := WithTokenScope(session, TokenScope{User: user, All: true})
	identities, _ := TokenPresetPermissions("identities_manage")
	narrowed := WithTokenScope(session, TokenScope{User: user, Permissions: identities})

	// A console session binds what its role lets it bind.
	if !TokenMayBind(session, admin, RoleOrgAdmin, false) {
		t.Error("a console session is refused org_admin")
	}
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		role   Role
		system bool
		want   bool
	}{
		{"full, org_admin", full, RoleOrgAdmin, false, false},
		{"full, installation administrator", full, RoleOrgAdmin, true, false},
		{"full, auditor", full, RoleOrgAuditor, false, true},
		{"full, operator", full, RoleOrgOperator, false, true},
		{"full, auditor of the installation", full, RoleOrgAuditor, true, true},
		{"identities, org_admin", narrowed, RoleOrgAdmin, false, false},
		{"identities, operator", narrowed, RoleOrgOperator, false, false},
		{"identities, auditor", narrowed, RoleOrgAuditor, false, false},
	} {
		// What the token's user holds, narrowed as Permissions does.
		holds := narrow(tc.ctx, org, user, admin)
		if got := TokenMayBind(tc.ctx, holds, tc.role, tc.system); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// A custom role: only permissions the token holds, never the export
	// of secrets, which no token holds.
	holds := narrow(full, org, user, admin)
	if !TokenMayGrant(full, holds, []Permission{AssetsRead, AssetsWrite}) {
		t.Error("a full token is refused a role within its rights")
	}
	if TokenMayGrant(full, holds, []Permission{AccountsRead, SecretsExport}) {
		t.Error("a token gives the export of secrets")
	}
	if TokenMayGrant(narrowed, narrow(narrowed, org, user, admin), []Permission{AssetsWrite}) {
		t.Error("a token gives a permission it does not hold")
	}
}
