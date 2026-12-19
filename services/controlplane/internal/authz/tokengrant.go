// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import "context"

// What an API token may hand out (ADR-0141). A token automates
// administration within its scope; it is not a way to make, from a script,
// an account that holds more than the token does: such an account would
// sign in to the console and do there what is closed to tokens.

// TokenMayGrant reports whether the request of ctx may give perms to
// someone else, holds being what its caller holds where the grant is made.
// A console session is not concerned. A request made with an API token
// gives only what the token itself holds, and never roles:write, which is
// a way to every other right.
func TokenMayGrant(ctx context.Context, holds Set, perms []Permission) bool {
	if _, ok := TokenScopeFrom(ctx); !ok {
		return true
	}
	for _, p := range perms {
		if p == RolesWrite || !holds.Has(p) {
			return false
		}
	}
	return true
}

// TokenMayBind is TokenMayGrant for a built-in role bound in an
// organization, the system one or not. org_admin holds roles:write and the
// export of secrets: no token binds it.
func TokenMayBind(ctx context.Context, holds Set, role Role, system bool) bool {
	return TokenMayGrant(ctx, holds, RolePermissions(role, system))
}
