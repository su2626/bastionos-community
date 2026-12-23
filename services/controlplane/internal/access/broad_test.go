// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// Policies that name their users and targets by attributes, stored and
// decided (ADR-0160).
func TestDecideWithBroadPolicies(t *testing.T) {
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
	dba, err := ids.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "DBA"})
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	db1, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: "srv-db-01", Address: "10.0.0.5", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := inv.CreateAccount(ctx, acme.ID, db1.ID, inventory.AccountCreate{Username: "root", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	pg, err := inv.CreateAccount(ctx, acme.ID, db1.ID, inventory.AccountCreate{Username: "postgres", CredentialType: inventory.CredentialPassword})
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
	create(Input{Name: "dba on databases", Effect: EffectAllow,
		UserFilter:   Filter{{AttrGroup, OpEquals, []string{"dba"}}},
		AssetFilter:  Filter{{AttrName, OpStartsWith, []string{"srv-db-"}}},
		AccountNames: []string{"postgres"}})
	decide := func(account Request) bool {
		t.Helper()
		d, err := s.Decide(ctx, acme.ID, account)
		if err != nil {
			t.Fatal(err)
		}
		return d.Allowed
	}
	onPG := Request{User: bob.ID, Account: pg.ID, Protocol: "ssh", At: time.Now()}
	onRoot := Request{User: bob.ID, Account: root.ID, Protocol: "ssh", At: time.Now()}
	if decide(onPG) {
		t.Fatal("bob is not a DBA yet")
	}
	if err := ids.AddGroupMember(ctx, acme.ID, dba.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	if !decide(onPG) || decide(onRoot) {
		t.Fatal("DBA: postgres only")
	}
	// A deny of every user on every account, at a lower priority than
	// the allow, does not decide; at the same priority it does.
	deny := create(Input{Name: "nobody", Effect: EffectDeny, Priority: 90, AllUsers: true, AllAssets: true})
	if !decide(onPG) {
		t.Fatal("a deny of a later priority decided")
	}
	in := Input{Name: "nobody", Effect: EffectDeny, AllUsers: true, AllAssets: true}
	if _, err := s.Replace(ctx, acme.ID, deny.ID, in); err != nil {
		t.Fatal(err)
	}
	if decide(onPG) {
		t.Fatal("a deny of the same priority did not decide")
	}
	got, err := s.Get(ctx, acme.ID, deny.ID)
	if err != nil || !got.AllUsers || !got.AllAssets || got.Priority != DefaultPriority {
		t.Fatalf("stored: %+v %v", got, err)
	}
}
