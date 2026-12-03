// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestDecideWithStoredPolicies(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	bea, err := ids.CreateMember(ctx, beta.ID, iam.UserCreate{Username: "bea", DisplayName: "Bea"})
	if err != nil {
		t.Fatal(err)
	}
	contractors, err := ids.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "contractors"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ids.AddGroupMember(ctx, acme.ID, contractors.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	asset, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := inv.CreateAccount(ctx, acme.ID, asset.ID, inventory.AccountCreate{Username: "root", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	create := func(in Input) Policy {
		t.Helper()
		var p Policy
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) (err error) { p, err = CreateTx(ctx, tx, acme.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
		return p
	}
	allow := create(Input{Name: "bob on web-01", Effect: EffectAllow, Users: []uuid.UUID{bob.ID}, Assets: []uuid.UUID{asset.ID}})
	deny := create(Input{Name: "contractors", Effect: EffectDeny, Groups: []uuid.UUID{contractors.ID}, Accounts: []uuid.UUID{acc.ID}})
	r := Request{User: bob.ID, Account: acc.ID, Protocol: "ssh", At: time.Now()}
	if d, err := s.Decide(ctx, acme.ID, r); err != nil || d.Allowed || len(d.Policies) != 1 || d.Policies[0] != deny.ID {
		t.Fatalf("deny through a group: %+v %v", d, err)
	}
	// Disabling the group does not lift its deny.
	disabled := iam.StatusDisabled
	if _, err := ids.UpdateGroup(ctx, acme.ID, contractors.ID, iam.GroupUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Decide(ctx, acme.ID, r); d.Allowed {
		t.Fatalf("a disabled group lifted its deny: %+v", d)
	}
	// Replacing the deny's subjects with someone else lifts it.
	carol, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "carol", DisplayName: "Carol"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Replace(ctx, acme.ID, deny.ID, Input{Name: "contractors", Effect: EffectDeny, Users: []uuid.UUID{carol.ID}, Accounts: []uuid.UUID{acc.ID}}); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Decide(ctx, acme.ID, r); !d.Allowed || d.Policies[0] != allow.ID || !slices.Equal(d.Actions, []string{ActionConnect}) {
		t.Fatalf("after replace: %+v", d)
	}
	// Actions are stored sorted, with defaults by effect; unknown or
	// repeated ones are refused.
	if !slices.Equal(allow.Actions, []string{ActionConnect}) || !slices.Equal(deny.Actions, AllActions) {
		t.Fatalf("default actions: %v %v", allow.Actions, deny.Actions)
	}
	files, err := s.Replace(ctx, acme.ID, allow.ID, Input{Name: "bob on web-01", Effect: EffectAllow, Users: []uuid.UUID{bob.ID},
		Assets: []uuid.UUID{asset.ID}, Actions: []string{ActionUpload, ActionDownload}})
	if err != nil || !slices.Equal(files.Actions, []string{ActionDownload, ActionUpload}) {
		t.Fatalf("replace actions: %+v %v", files.Actions, err)
	}
	if d, _ := s.Decide(ctx, acme.ID, r); !d.Allowed || !slices.Equal(d.Actions, []string{ActionDownload, ActionUpload}) {
		t.Fatalf("transfers only: %+v", d)
	}
	for _, bad := range [][]string{{"share"}, {ActionUpload, ActionUpload}} {
		if _, err := s.Replace(ctx, acme.ID, allow.ID, Input{Name: "bob on web-01", Effect: EffectAllow, Users: []uuid.UUID{bob.ID},
			Assets: []uuid.UUID{asset.ID}, Actions: bad}); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("actions %v: %v", bad, err)
		}
	}
	// A new effect keeps the actions written with it (migration 0014 resets
	// them only for a previous version, which does not write them).
	flipped, err := s.Replace(ctx, acme.ID, allow.ID, Input{Name: "bob on web-01", Effect: EffectDeny, Users: []uuid.UUID{bob.ID},
		Assets: []uuid.UUID{asset.ID}, Actions: []string{ActionDownload}})
	if err != nil || !slices.Equal(flipped.Actions, []string{ActionDownload}) {
		t.Fatalf("effect change: %+v %v", flipped.Actions, err)
	}
	if _, err := s.Replace(ctx, acme.ID, allow.ID, Input{Name: "bob on web-01", Effect: EffectAllow, Users: []uuid.UUID{bob.ID},
		Assets: []uuid.UUID{asset.ID}, Actions: []string{ActionDownload, ActionUpload}}); err != nil {
		t.Fatal(err)
	}
	// Another organization's people and accounts are out of reach.
	if _, err := s.Replace(ctx, acme.ID, deny.ID, Input{Name: "contractors", Effect: EffectDeny, Users: []uuid.UUID{bea.ID}, Accounts: []uuid.UUID{acc.ID}}); !errors.Is(err, ErrUnknownReference) {
		t.Errorf("cross-org subject: %v", err)
	}
	if _, err := s.Decide(ctx, beta.ID, r); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org account: %v", err)
	}
	if _, err := s.Get(ctx, beta.ID, allow.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org get: %v", err)
	}
	// Leaving the organization removes a user from its policies.
	if err := ids.RemoveMember(ctx, acme.ID, carol.ID); err != nil {
		t.Fatal(err)
	}
	p, err := s.Get(ctx, acme.ID, deny.ID)
	if err != nil || len(p.Users) != 0 {
		t.Fatalf("after carol left: %+v %v", p, err)
	}
}

// A deny on a node applies to every asset below it, however deep.
func TestDecideDeepNodeTree(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	top, err := inv.CreateNode(ctx, acme.ID, uuid.Nil, "n0")
	if err != nil {
		t.Fatal(err)
	}
	leaf := top
	for i := 1; i <= 100; i++ {
		if leaf, err = inv.CreateNode(ctx, acme.ID, leaf.ID, fmt.Sprintf("n%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	asset, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: "deep", Address: "10.0.0.9", Platform: "linux", NodeID: leaf.ID})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := inv.CreateAccount(ctx, acme.ID, asset.ID, inventory.AccountCreate{Username: "root", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	var deny Policy
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		if _, err := CreateTx(ctx, tx, acme.ID, Input{Name: "bob on root", Effect: EffectAllow, Users: []uuid.UUID{bob.ID}, Accounts: []uuid.UUID{acc.ID}}); err != nil {
			return err
		}
		deny, err = CreateTx(ctx, tx, acme.ID, Input{Name: "nobody under n0", Effect: EffectDeny, Users: []uuid.UUID{bob.ID}, Nodes: []uuid.UUID{top.ID}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d, err := New(db).Decide(ctx, acme.ID, Request{User: bob.ID, Account: acc.ID, Protocol: "ssh", At: time.Now()})
	if err != nil || d.Allowed || len(d.Policies) != 1 || d.Policies[0] != deny.ID {
		t.Fatalf("deny 100 levels up: %+v %v", d, err)
	}
}
