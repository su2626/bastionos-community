// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTokenPresetsUseKnownPermissions(t *testing.T) {
	names := map[string]bool{}
	for _, p := range TokenPresets() {
		if names[p.Name] || p.Name == PresetFull || p.Name == PresetCustom {
			t.Errorf("preset %q twice or reserved", p.Name)
		}
		names[p.Name] = true
		for _, perm := range p.Permissions {
			if !KnownPermission(perm) {
				t.Errorf("preset %s: unknown permission %s", p.Name, perm)
			}
		}
	}
	ro, _ := TokenPresetPermissions("read_only")
	for _, p := range ro {
		if !strings.HasSuffix(string(p), ":read") {
			t.Errorf("read_only holds %s", p)
		}
	}
	if !KnownPermission(InstallUsersWrite) || KnownPermission("root:all") {
		t.Error("KnownPermission")
	}
}

func TestNarrow(t *testing.T) {
	user, other, org, org2 := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	set := Set{OrgRead: {}, AssetsRead: {}, AssetsWrite: {}}
	ctx := WithTokenScope(t.Context(), TokenScope{User: user, Permissions: []Permission{AssetsRead}})
	got := narrow(ctx, org, user, set)
	if len(got) != 2 || !got.Has(OrgRead) || !got.Has(AssetsRead) {
		t.Errorf("narrowed %v", got)
	}
	// Another user's permissions are not the token's business.
	if got := narrow(ctx, org, other, set); len(got) != 3 {
		t.Errorf("other user narrowed: %v", got)
	}
	full := WithTokenScope(t.Context(), TokenScope{User: user, All: true, Org: org})
	if got := narrow(full, org, user, set); len(got) != 3 {
		t.Errorf("full token: %v", got)
	}
	if got := narrow(full, org2, user, set); len(got) != 0 {
		t.Errorf("other organization: %v", got)
	}
	// Limited to one organization, even the system one: never the
	// installation's permissions.
	sys := Set{OrgRead: {}, InstallUsersWrite: {}}
	sysToken := WithTokenScope(t.Context(), TokenScope{User: user, All: true, Org: org})
	if got := narrow(sysToken, org, user, sys); len(got) != 1 || got.Has(InstallUsersWrite) {
		t.Errorf("org token kept installation permissions: %v", got)
	}
	if got := narrow(WithTokenScope(t.Context(), TokenScope{User: user, All: true}), org, user, sys); len(got) != 2 {
		t.Errorf("unlimited full token: %v", got)
	}
	if got := narrow(full, org, user, Set{OrgRead: {}, SecretsExport: {}}); got.Has(SecretsExport) {
		t.Errorf("full token holds secrets:export: %v", got)
	}
	if KnownPermission(SecretsExport) {
		t.Error("secrets:export offered to tokens")
	}
	if got := narrow(t.Context(), org, user, set); len(got) != 3 {
		t.Errorf("no token: %v", got)
	}
}
