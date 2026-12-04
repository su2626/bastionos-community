// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// A connection never outlives the access that allows it.
func TestExpiry(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	soon, late := now.Add(15*time.Minute), now.Add(24*time.Hour)
	for _, tc := range []struct {
		name  string
		until *time.Time
		want  time.Time
	}{
		{"unbounded", nil, now.Add(8 * time.Hour)},
		{"grant ends in 15 minutes", &soon, soon},
		{"grant ends after the lifetime", &late, now.Add(8 * time.Hour)},
	} {
		if got := expiry(now, 8*time.Hour, tc.until); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Needs BASTION_TEST_DATABASE_URL (see storetest).
func TestHeartbeatEndsWithTheAccess(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	org, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ids.CreateMember(ctx, org.ID, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	asset, err := inv.CreateAsset(ctx, org.ID, inventory.AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := inv.CreateAccount(ctx, org.ID, asset.ID, inventory.AccountCreate{Username: "root", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	policies := access.New(db)
	s := New(db, nil)
	now := time.Now().UTC().Truncate(time.Microsecond)
	s.now = func() time.Time { return now }
	const gateway = "ssh-gateway"
	open := func(expires time.Time, ps ...uuid.UUID) uuid.UUID {
		t.Helper()
		id := uuid.Must(uuid.NewV7())
		if ps == nil {
			ps = []uuid.UUID{}
		}
		if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway, policies, actions,
				authorized_at, expires_at) VALUES ($1, $2, $3, $4, $5, 'ssh', $6, $7, '{connect}', $8, $9)`,
				id, org.ID, bob.ID, asset.ID, acc.ID, gateway, ps, now, expires)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	beat := func(id uuid.UUID) bool {
		t.Helper()
		terminate, err := s.Heartbeat(ctx, org.ID, id, gateway)
		if err != nil {
			t.Fatal(err)
		}
		return terminate
	}
	grant := func(ref string, d time.Duration) access.Policy {
		t.Helper()
		p, err := policies.CreateGrant(ctx, org.ID, "access-workflow", access.GrantInput{User: bob.ID, Account: acc.ID,
			Actions: []string{access.ActionConnect}, ValidUntil: now.Add(d), Reference: ref}, now)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// The decision of a grant that ends in 15 minutes ends with it.
	g := grant("req-1", 15*time.Minute)
	d, err := policies.Decide(ctx, org.ID, access.Request{User: bob.ID, Account: acc.ID, Protocol: "ssh", At: now})
	if err != nil || !d.Allowed || d.Until == nil || !d.Until.Equal(g.ValidUntil.UTC()) {
		t.Fatalf("decision: %+v %v", d, err)
	}
	if got := expiry(now, s.Lifetime, d.Until); !got.Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("expiry: %v", got)
	}

	// Revoking the grant ends the connection it authorized, not another.
	standing, err := policies.CreateGrant(ctx, org.ID, "access-workflow", access.GrantInput{User: bob.ID, Account: acc.ID,
		Actions: []string{access.ActionConnect}, ValidUntil: now.Add(time.Hour), Reference: "req-2"}, now)
	if err != nil {
		t.Fatal(err)
	}
	revoked, kept, none := open(now.Add(8*time.Hour), g.ID), open(now.Add(8*time.Hour), standing.ID), open(now.Add(8*time.Hour))
	for _, id := range []uuid.UUID{revoked, kept, none} {
		if beat(id) {
			t.Fatalf("connection %s ends while its access stands", id)
		}
	}
	if err := policies.DeleteGrant(ctx, org.ID, "access-workflow", g.ID); err != nil {
		t.Fatal(err)
	}
	if !beat(revoked) {
		t.Error("the connection of a revoked grant goes on")
	}
	if beat(kept) || beat(none) {
		t.Error("revoking a grant ended another connection")
	}

	// An ended grant ends its connection too.
	now = now.Add(61 * time.Minute)
	if !beat(kept) {
		t.Error("the connection of an ended grant goes on")
	}
	// So does a connection past its expiry, whatever allowed it.
	if late := open(now.Add(-time.Second)); !beat(late) {
		t.Error("a connection past its expiry goes on")
	}

	// Two allows authorized a connection; one becomes a deny. Both still
	// stand and one still allows, yet a new connection would be refused:
	// the next decision ends this one.
	create := func(in access.Input) access.Policy {
		t.Helper()
		var p access.Policy
		if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) (err error) { p, err = access.CreateTx(ctx, tx, org.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := create(access.Input{Name: "first", Effect: access.EffectAllow, Users: []uuid.UUID{bob.ID}, Accounts: []uuid.UUID{acc.ID}})
	second := create(access.Input{Name: "second", Effect: access.EffectAllow, Users: []uuid.UUID{bob.ID}, Assets: []uuid.UUID{asset.ID}})
	both, narrowed := open(now.Add(8*time.Hour), first.ID, second.ID), open(now.Add(8*time.Hour), second.ID)
	if beat(both) || beat(narrowed) {
		t.Fatal("a connection ends while its policies allow it")
	}
	if _, err := policies.Replace(ctx, org.ID, first.ID, access.Input{Name: "first", Effect: access.EffectDeny, Users: []uuid.UUID{bob.ID},
		Accounts: []uuid.UUID{acc.ID}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(RecheckInterval)
	if !beat(both) || !beat(narrowed) {
		t.Error("a connection goes on after one of its allows became a deny")
	}
	// A policy narrowed in place: the user is taken out of it.
	if err := policies.Delete(ctx, org.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	left := open(now.Add(8*time.Hour), second.ID)
	if beat(left) {
		t.Fatal("a connection ends while its policy allows it")
	}
	if err := policies.RemoveUser(ctx, org.ID, second.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	if beat(left) {
		t.Error("the decision is made again at every heartbeat")
	}
	now = now.Add(RecheckInterval)
	if !beat(left) {
		t.Error("a connection goes on after its user left the policy")
	}
}
