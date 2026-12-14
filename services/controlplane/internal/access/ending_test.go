// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// TestAnnounceEnding covers ADR-0127: an allow that ends within a week is
// audited once per end, again when its end moves; denies, disabled
// policies, far ends and past ends are not.
func TestAnnounceEnding(t *testing.T) {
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
	asset, err := inventory.New(db).CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	create := func(name, effect string, until time.Time, status string) Policy {
		t.Helper()
		var p Policy
		in := Input{Name: name, Effect: effect, Users: []uuid.UUID{bob.ID}, Assets: []uuid.UUID{asset.ID}, ValidUntil: &until, Status: status}
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) (err error) { p, err = CreateTx(ctx, tx, acme.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
		return p
	}
	soon := create("contractor", EffectAllow, now.Add(3*24*time.Hour), StatusActive)
	create("far", EffectAllow, now.Add(30*24*time.Hour), StatusActive)
	create("deny", EffectDeny, now.Add(24*time.Hour), StatusActive)
	create("off", EffectAllow, now.Add(24*time.Hour), StatusDisabled)

	s := New(db)
	events := func() []map[string]any {
		t.Helper()
		var out []map[string]any
		err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT envelope FROM audit_events WHERE schema = $1 ORDER BY seq", PolicyEnding)
			if err != nil {
				return err
			}
			raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
			for _, raw := range raws {
				var e map[string]any
				if err := json.Unmarshal(raw, &e); err != nil {
					return err
				}
				out = append(out, e)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if n, err := s.AnnounceEnding(ctx, now); err != nil || n != 1 {
		t.Fatalf("first pass: %d %v", n, err)
	}
	if n, err := s.AnnounceEnding(ctx, now.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("second pass announced again: %d %v", n, err)
	}
	ev := events()
	if len(ev) != 1 {
		t.Fatalf("events: %v", ev)
	}
	data, _ := ev[0]["data"].(map[string]any)
	users, _ := data["users"].([]any)
	if data["name"] != "contractor" || len(users) != 1 || users[0] != bob.ID.String() {
		t.Errorf("event data: %v", data)
	}
	// Extended by two days: announced again for the new end.
	moved := now.Add(5 * 24 * time.Hour)
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE access_policies SET valid_until = $2 WHERE id = $1", soon.ID, moved)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AnnounceEnding(ctx, now.Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("after the end moved: %d %v", n, err)
	}
	// Past its end, nothing more.
	if n, err := s.AnnounceEnding(ctx, moved.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("after the end: %d %v", n, err)
	}
}
