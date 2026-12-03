// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// All lists every protocol the user may open, and agrees with Decide on
// each account and protocol: an asset reached only by RDP is listed.
func TestAllMatchesDecide(t *testing.T) {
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
	prod, err := inv.CreateNode(ctx, acme.ID, uuid.Nil, "production")
	if err != nil {
		t.Fatal(err)
	}
	asset := func(name string, node uuid.UUID, platform string, tags ...string) inventory.Asset {
		t.Helper()
		a, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: name, Address: "10.0.0." + name[len(name)-1:], Platform: platform, NodeID: node, Tags: tags})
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
	win := asset("win-1", uuid.Nil, "windows") // rdp and ssh
	web := asset("web-2", prod.ID, "linux", "env=prod")
	pg := asset("pg-3", prod.ID, "postgresql")
	hidden := asset("pay-4", uuid.Nil, "linux")
	winAdmin := account(win, "Administrator")
	webRoot := account(web, "root")
	pgAdmin := account(pg, "postgres")
	payRoot := account(hidden, "root")

	create := func(in Input) {
		t.Helper()
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error { _, err := CreateTx(ctx, tx, acme.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// The windows desktop by RDP only, as a person writes it; production by
	// anything.
	create(Input{Name: "RDP", Effect: EffectAllow, Users: []uuid.UUID{bob.ID}, Assets: []uuid.UUID{win.ID}, Protocols: []string{"rdp"}})
	create(Input{Name: "prod", Effect: EffectAllow, Users: []uuid.UUID{bob.ID}, Nodes: []uuid.UUID{prod.ID}})

	s := New(db)
	now := time.Now()
	client := netip.MustParseAddr("192.0.2.1")
	got, err := s.All(ctx, acme.ID, bob.ID, client, now, AccessFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 3 || len(got.Assets) != 3 || got.Assets[0].ID != pg.ID || got.Assets[1].ID != web.ID || got.Assets[2].ID != win.ID {
		t.Fatalf("bob's access: %+v", got)
	}
	if w := got.Assets[2]; len(w.Access) != 1 || w.Access[0].Protocol != "rdp" || w.Access[0].Port != 3389 ||
		len(w.Access[0].Accounts) != 1 || w.Access[0].Accounts[0].ID != winAdmin.ID {
		t.Fatalf("the windows desktop: %+v", w)
	}
	if got.Platforms["windows"] != 1 || got.Platforms["linux"] != 1 || got.Platforms["postgresql"] != 1 || len(got.Nodes) != 1 {
		t.Fatalf("platforms and nodes: %+v %+v", got.Platforms, got.Nodes)
	}
	// Every account and protocol as Decide has it.
	listed := map[[2]string]bool{}
	for _, a := range got.Assets {
		for _, p := range a.Access {
			for _, c := range p.Accounts {
				listed[[2]string{c.ID.String(), p.Protocol}] = true
			}
		}
	}
	for _, c := range []uuid.UUID{winAdmin.ID, webRoot.ID, pgAdmin.ID, payRoot.ID} {
		for _, p := range []string{"ssh", "rdp", "postgresql"} {
			d, err := s.Decide(ctx, acme.ID, Request{User: bob.ID, Account: c, Protocol: p, SourceIP: client, At: now})
			if err != nil {
				t.Fatal(err)
			}
			if listed[[2]string{c.String(), p}] != d.Allowed {
				t.Errorf("account %v by %s: listed %v, decided %+v", c, p, !d.Allowed, d)
			}
		}
	}

	// Filters: by text (name, address, tag), node, platform, and pages.
	for _, tc := range []struct {
		f     AccessFilter
		total int
		first uuid.UUID
		n     int
	}{
		{AccessFilter{Q: "WIN"}, 1, win.ID, 1},
		{AccessFilter{Q: "env=prod"}, 1, web.ID, 1},
		{AccessFilter{Q: "10.0.0.3"}, 1, pg.ID, 1},
		{AccessFilter{Node: prod.ID}, 2, pg.ID, 2},
		{AccessFilter{Platforms: []string{"windows", "linux"}}, 2, web.ID, 2},
		{AccessFilter{Offset: 1, Limit: 1}, 3, web.ID, 1},
		{AccessFilter{Offset: 9, Limit: 1}, 3, uuid.Nil, 0},
	} {
		got, err := s.All(ctx, acme.ID, bob.ID, client, now, tc.f)
		if err != nil {
			t.Fatal(err)
		}
		if got.Total != tc.total || len(got.Assets) != tc.n || (tc.n > 0 && got.Assets[0].ID != tc.first) {
			t.Errorf("filter %+v: %+v", tc.f, got)
		}
	}
	// A platform filter leaves the counts by platform as they were.
	if got, _ := s.All(ctx, acme.ID, bob.ID, client, now, AccessFilter{Platforms: []string{"windows"}}); got.Platforms["linux"] != 1 {
		t.Errorf("counts under a platform filter: %+v", got.Platforms)
	}
	// Someone outside the organization sees nothing.
	if got, err := s.All(ctx, acme.ID, uuid.New(), client, now, AccessFilter{}); err != nil || len(got.Assets) != 0 {
		t.Errorf("stranger: %+v %v", got, err)
	}
}
