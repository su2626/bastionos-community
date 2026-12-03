// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestNormalizeTags(t *testing.T) {
	got, ok := normalizeTags([]string{" Prod ", "linux", "prod", "team=payments", "zone:eu/west-1"})
	if !ok || !slices.Equal(got, []string{"linux", "prod", "team=payments", "zone:eu/west-1"}) {
		t.Fatalf("normalized %v %v", got, ok)
	}
	for _, bad := range [][]string{{""}, {"-x"}, {"a b"}, {"é"}, {strings.Repeat("a", 65)}, {"a,b"}} {
		if _, ok := normalizeTags(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	many := make([]string, MaxTags+1)
	for i := range many {
		many[i] = "t" + string(rune('a'+i))
	}
	if _, ok := normalizeTags(many); ok {
		t.Error("21 tags accepted")
	}
	if _, ok := normalizeTags(append(many[:MaxTags], many[0])); !ok {
		t.Error("20 tags with a duplicate refused")
	}
}

func TestAssetTags(t *testing.T) {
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
	s := New(db)
	web, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux", Tags: []string{"Prod", "linux", "prod"}})
	if err != nil || !slices.Equal(web.Tags, []string{"linux", "prod"}) {
		t.Fatalf("created %v %v", web.Tags, err)
	}
	db1, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "db-01", Address: "10.0.0.2", Platform: "linux", Tags: []string{"prod", "postgres"}})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "dev-01", Address: "10.0.0.3", Platform: "linux"})
	if err != nil || dev.Tags == nil || len(dev.Tags) != 0 {
		t.Fatalf("no tags: %#v %v", dev.Tags, err)
	}
	if _, err := s.CreateAsset(ctx, beta.ID, AssetCreate{Name: "other", Address: "10.0.0.9", Platform: "linux", Tags: []string{"prod"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "bad", Address: "10.0.0.4", Platform: "linux", Tags: []string{"bad tag"}}); !errors.Is(err, iam.ErrInvalid) {
		t.Fatalf("invalid tag: %v", err)
	}

	names := func(f AssetFilter) []string {
		t.Helper()
		as, _, err := s.ListAssets(ctx, acme.ID, f, iam.Page{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range as {
			out = append(out, a.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(AssetFilter{Tags: []string{"PROD"}}); !slices.Equal(got, []string{"db-01", "web-01"}) {
		t.Errorf("tag prod: %v", got)
	}
	if got := names(AssetFilter{Tags: []string{"prod", "linux"}}); !slices.Equal(got, []string{"web-01"}) {
		t.Errorf("prod and linux: %v", got)
	}
	if got := names(AssetFilter{Tags: []string{"nope"}}); len(got) != 0 {
		t.Errorf("unknown tag: %v", got)
	}
	if _, _, err := s.ListAssets(ctx, acme.ID, AssetFilter{Tags: []string{"bad tag"}}, iam.Page{Limit: 50}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("invalid filter: %v", err)
	}

	// Update replaces the set; other fields keep the tags.
	up, err := s.UpdateAsset(ctx, acme.ID, db1.ID, AssetUpdate{Tags: &[]string{"staging"}})
	if err != nil || !slices.Equal(up.Tags, []string{"staging"}) {
		t.Fatalf("update %v %v", up.Tags, err)
	}
	up, err = s.UpdateAsset(ctx, acme.ID, db1.ID, AssetUpdate{Description: ptr("primary")})
	if err != nil || !slices.Equal(up.Tags, []string{"staging"}) {
		t.Fatalf("other field %v %v", up.Tags, err)
	}
	if up, err = s.UpdateAsset(ctx, acme.ID, db1.ID, AssetUpdate{Tags: &[]string{}}); err != nil || len(up.Tags) != 0 {
		t.Fatalf("clear %v %v", up.Tags, err)
	}

	// Tag list: this organization's only, with counts, by prefix.
	tags, err := s.ListTags(ctx, acme.ID, "")
	if err != nil || !slices.Equal(tags, []TagCount{{"linux", 1}, {"prod", 1}}) {
		t.Fatalf("tags %v %v", tags, err)
	}
	if tags, err = s.ListTags(ctx, acme.ID, "Li"); err != nil || !slices.Equal(tags, []TagCount{{"linux", 1}}) {
		t.Fatalf("prefix %v %v", tags, err)
	}
	if tags, err = s.ListTags(ctx, beta.ID, ""); err != nil || !slices.Equal(tags, []TagCount{{"prod", 1}}) {
		t.Fatalf("beta %v %v", tags, err)
	}

	// The database refuses what the store would never write.
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE assets SET tags = '{\"Bad Tag\"}' WHERE id = $1", web.ID)
		return err
	}); err == nil {
		t.Error("invalid tag stored")
	}
}
