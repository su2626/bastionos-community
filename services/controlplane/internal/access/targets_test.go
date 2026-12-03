// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// Targets agrees with Decide on every account: it is the list of what the
// gateway would let the user open, nothing more.
func TestTargetsMatchDecide(t *testing.T) {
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
	carol, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "carol", DisplayName: "Carol"})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := ids.CreateGroup(ctx, acme.ID, iam.GroupCreate{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ids.AddGroupMember(ctx, acme.ID, ops.ID, bob.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	prod, err := inv.CreateNode(ctx, acme.ID, uuid.Nil, "production")
	if err != nil {
		t.Fatal(err)
	}
	web, err := inv.CreateNode(ctx, acme.ID, prod.ID, "web")
	if err != nil {
		t.Fatal(err)
	}
	hidden, err := inv.CreateNode(ctx, acme.ID, uuid.Nil, "finance")
	if err != nil {
		t.Fatal(err)
	}
	asset := func(name string, node uuid.UUID, platform string) inventory.Asset {
		t.Helper()
		a, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: name, Address: "10.0.0.1", Platform: platform, NodeID: node})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	account := func(a inventory.Asset, user string) inventory.Account {
		t.Helper()
		c, err := inv.CreateAccount(ctx, acme.ID, a.ID, inventory.AccountCreate{Username: user, CredentialType: inventory.CredentialPassword})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	web1, web2 := asset("web-01", web.ID, "linux"), asset("Web-02", web.ID, "linux")
	pay := asset("pay-01", hidden.ID, "linux")
	pg := asset("pg-01", prod.ID, "postgresql") // no ssh protocol
	web1root, web1deploy := account(web1, "root"), account(web1, "deploy")
	web2root := account(web2, "root")
	payroot := account(pay, "root")
	pgadmin := account(pg, "postgres")
	off := asset("off-01", web.ID, "linux")
	offroot := account(off, "root")
	disabled := iam.StatusDisabled
	if _, err := inv.UpdateAsset(ctx, acme.ID, off.ID, inventory.AssetUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}

	create := func(in Input) {
		t.Helper()
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error { _, err := CreateTx(ctx, tx, acme.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// ops may use everything in production; root on web-02 is denied;
	// the deploy account only gets files. carol only gets finance, from
	// the office network.
	create(Input{Name: "ops", Effect: EffectAllow, Groups: []uuid.UUID{ops.ID}, Nodes: []uuid.UUID{prod.ID}})
	create(Input{Name: "no root on web-02", Effect: EffectDeny, Users: []uuid.UUID{bob.ID}, Accounts: []uuid.UUID{web2root.ID}})
	create(Input{Name: "deploy files", Effect: EffectAllow, Users: []uuid.UUID{bob.ID}, Accounts: []uuid.UUID{web1deploy.ID},
		Actions: []string{ActionDownload, ActionUpload}})
	create(Input{Name: "deploy no shell", Effect: EffectDeny, Users: []uuid.UUID{bob.ID}, Accounts: []uuid.UUID{web1deploy.ID},
		Actions: []string{ActionConnect}})
	create(Input{Name: "finance", Effect: EffectAllow, Users: []uuid.UUID{carol.ID}, Nodes: []uuid.UUID{hidden.ID}, SourceCIDRs: []string{"192.0.2.0/24"}})

	s := New(db)
	now := time.Now()
	office := netip.MustParseAddr("192.0.2.10")
	got, err := s.Targets(ctx, acme.ID, bob.ID, office, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Truncated || len(got.Assets) != 1 || got.Assets[0].ID != web1.ID || got.Assets[0].Port != 22 || got.Assets[0].Node != web.ID {
		t.Fatalf("bob's targets: %+v", got)
	}
	accounts := got.Assets[0].Accounts
	if len(accounts) != 2 || accounts[0].Username != "deploy" || !slices.Equal(accounts[0].Actions, []string{ActionDownload, ActionUpload}) ||
		accounts[1].ID != web1root.ID || !slices.Equal(accounts[1].Actions, []string{ActionConnect}) {
		t.Fatalf("bob's accounts on web-01: %+v", accounts)
	}
	// Only the nodes above an allowed asset: not finance.
	if len(got.Nodes) != 2 || !slices.ContainsFunc(got.Nodes, func(n TargetNode) bool { return n.ID == web.ID && n.Parent == prod.ID && n.Name == "web" }) ||
		!slices.ContainsFunc(got.Nodes, func(n TargetNode) bool { return n.ID == prod.ID && n.Parent == uuid.Nil }) {
		t.Fatalf("bob's nodes: %+v", got.Nodes)
	}
	// The same answer as Decide, account by account.
	for _, user := range []uuid.UUID{bob.ID, carol.ID} {
		for _, client := range []netip.Addr{office, netip.MustParseAddr("198.51.100.1"), {}} {
			list, err := s.Targets(ctx, acme.ID, user, client, now)
			if err != nil {
				t.Fatal(err)
			}
			listed := map[uuid.UUID][]string{}
			for _, a := range list.Assets {
				for _, c := range a.Accounts {
					listed[c.ID] = c.Actions
				}
			}
			for _, c := range []uuid.UUID{web1root.ID, web1deploy.ID, web2root.ID, payroot.ID, pgadmin.ID, offroot.ID} {
				d, err := s.Decide(ctx, acme.ID, Request{User: user, Account: c, Protocol: "ssh", SourceIP: client, At: now})
				if err != nil {
					t.Fatal(err)
				}
				actions, ok := listed[c]
				if ok != d.Allowed || (ok && !slices.Equal(actions, d.Actions)) {
					t.Errorf("user %v from %v, account %v: listed %v %v, decided %+v", user, client, c, ok, actions, d)
				}
			}
		}
	}
	// carol sees finance only from the office.
	if list, _ := s.Targets(ctx, acme.ID, carol.ID, office, now); len(list.Assets) != 1 || list.Assets[0].ID != pay.ID {
		t.Errorf("carol from the office: %+v", list)
	}
	if list, _ := s.Targets(ctx, acme.ID, carol.ID, netip.Addr{}, now); len(list.Assets) != 0 {
		t.Errorf("carol from an unknown address: %+v", list)
	}

	// Someone outside the organization, or disabled, sees nothing.
	if list, err := s.Targets(ctx, acme.ID, uuid.New(), office, now); err != nil || len(list.Assets) != 0 {
		t.Errorf("stranger: %+v %v", list, err)
	}
	if _, err := ids.SetUserStatus(ctx, bob.ID, disabled); err != nil {
		t.Fatal(err)
	}
	if list, err := s.Targets(ctx, acme.ID, bob.ID, office, now); err != nil || len(list.Assets) != 0 {
		t.Errorf("disabled user: %+v %v", list, err)
	}
}
