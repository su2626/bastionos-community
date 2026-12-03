// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

func editionPayload(id string, e license.Edition, installation string) license.Payload {
	p := payload(id, 0)
	p.Edition, p.MaxAssets, p.InstanceBinding = e, license.EditionMaxAssets[e], installation
	return p
}

func TestEditionsAndAssetCap(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin-ed")
	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Tier != license.EditionCommunity || len(st.Features) != 0 || st.Assets.Max != 0 {
		t.Fatalf("no license: %+v", st)
	}
	inst := st.InstallationID.String()

	// A license of the four editions bound to another installation is
	// refused, and one that is not bound cannot be signed (Validate).
	if _, err := s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-other", license.EditionBasic, "00000000-0000-0000-0000-000000000001")), registryDoc(t, 3)); err == nil {
		t.Fatal("license of another installation accepted")
	} else {
		refused(t, err, ReasonInstance)
	}
	unbound := editionPayload("lic-unbound", license.EditionBasic, "")
	if _, err := s.Import(ctx, admin, licenseDoc(t, unbound), registryDoc(t, 3)); err == nil {
		t.Fatal("unbound basic license accepted")
	} else {
		refused(t, err, ReasonInvalidPayload)
	}
	// Issued after now: refused.
	future := editionPayload("lic-future", license.EditionBasic, inst)
	future.IssuedAt, future.NotBefore = t0.Add(48*time.Hour), t0.Add(-time.Hour)
	if _, err := s.Import(ctx, admin, licenseDoc(t, future), registryDoc(t, 3)); err == nil {
		t.Fatal("license issued in the future accepted")
	} else {
		refused(t, err, ReasonIssuedInFuture)
	}

	st, err = s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-basic", license.EditionBasic, inst)), registryDoc(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	if st.Tier != license.EditionBasic || !st.Opens(license.FeatureSSO) || st.Opens(license.FeatureMultiOrg) ||
		st.Assets.Max != 50 || st.License.MaxAssets != 50 || st.License.Tier != license.EditionBasic {
		t.Fatalf("basic: %+v", st)
	}

	// 51 assets over two organizations and the system organization, which
	// counts like any other (PT2-01): the overage starts, additions are
	// refused 7 days later, nothing before.
	ids, inv := iam.New(db), inventory.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "beta")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 51 {
		o := acme.ID
		switch {
		case i == 50:
			o = store.SystemOrgID
		case i%2 == 1:
			o = beta.ID
		}
		if _, err := inv.CreateAsset(ctx, o, inventory.AssetCreate{Name: fmt.Sprintf("srv-%02d", i), Address: "10.0.0.1", Platform: "linux"}); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ = s.State(ctx); st.Assets.Used != 51 || st.Assets.OverageSince == nil || !st.Assets.OverageSince.Equal(t0) ||
		st.Assets.AdditionsRefused(*clock) || st.Limited != "" || !st.Opens(license.FeatureSSO) {
		t.Fatalf("asset overage starts: %+v", st.Assets)
	}
	*clock = t0.Add(AssetOverageGrace - time.Minute)
	if st, _ = s.State(ctx); st.Assets.AdditionsRefused(*clock) {
		t.Fatal("refused before 7 days")
	}
	*clock = t0.Add(AssetOverageGrace)
	if st, _ = s.State(ctx); !st.Assets.AdditionsRefused(*clock) || st.Limited != "" || !st.Opens(license.FeatureSSO) || len(st.Modules) != 2 {
		t.Fatalf("after 7 days only additions are refused: %+v", st)
	}
	// Removing and importing again keeps the start.
	if _, err := s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if st, err = s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-basic-2", license.EditionBasic, inst)), nil); err != nil ||
		!st.Assets.OverageSince.Equal(t0) || !st.Assets.AdditionsRefused(*clock) {
		t.Fatalf("re-import: %+v %v", st.Assets, err)
	}
	// Standard (500) ends it.
	if st, err = s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-std", license.EditionStandard, inst)), nil); err != nil ||
		st.Assets.OverageSince != nil || st.Assets.Max != 500 || !st.Opens(license.FeatureMultiOrg) {
		t.Fatalf("standard: %+v %v", st, err)
	}
	// Ultimate and the legacy enterprise edition: unlimited, every feature.
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-legacy", 0)), nil); err != nil ||
		st.Tier != license.EditionUltimate || st.Assets.Max != 0 || !slices.Equal(st.Features, license.Features(license.EditionUltimate)) {
		t.Fatalf("legacy enterprise: %+v %v", st, err)
	}
	// The legacy pro edition reads as basic, with basic's cap though it
	// signs none (PT2-02): the 51 assets are an overage again.
	pro := payload("lic-pro", 0)
	pro.Edition = license.EditionPro
	if st, err = s.Import(ctx, admin, licenseDoc(t, pro), nil); err != nil ||
		st.Tier != license.EditionBasic || st.Assets.Max != 50 || st.License.MaxAssets != 50 || st.Assets.OverageSince == nil {
		t.Fatalf("legacy pro: %+v %v", st, err)
	}
}

func TestClockMovedBack(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin-clock")
	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inst := st.InstallationID.String()
	*clock = t0.Add(30 * 24 * time.Hour)
	if _, err := s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-std", license.EditionStandard, inst)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	// A few hours back is tolerated.
	*clock = t0.Add(30*24*time.Hour - 12*time.Hour)
	if st, _ = s.State(ctx); st.ClockBehind || st.Limited != "" {
		t.Fatalf("12 hours back: %+v", st)
	}
	// Two days back: the license counts as expired, Community features.
	*clock = t0.Add(28 * 24 * time.Hour)
	if st, _ = s.State(ctx); !st.ClockBehind || st.Limited != LimitClock || st.Tier != license.EditionCommunity || len(st.Features) != 0 || len(st.Modules) != 0 {
		t.Fatalf("two days back: %+v", st)
	}
	// The clock catches up: back to Standard.
	*clock = t0.Add(31 * 24 * time.Hour)
	if st, _ = s.State(ctx); st.ClockBehind || st.Limited != "" || st.Tier != license.EditionStandard {
		t.Fatalf("caught up: %+v", st)
	}
}

func TestAssetGraceCeiling(t *testing.T) {
	for cap, want := range map[int]int{0: 0, -1: 0, 10: 15, 25: 30, 50: 60, 500: 600} {
		if got := AssetGraceCeiling(cap); got != want {
			t.Errorf("AssetGraceCeiling(%d) = %d, want %d", cap, got, want)
		}
	}
	now := time.Now()
	later := now.Add(time.Hour)
	for name, c := range map[string]struct {
		a    Assets
		want bool
	}{
		"no cap":            {Assets{Used: 1000}, false},
		"under the ceiling": {Assets{Max: 50, Used: 59, Ceiling: 60, RefusedFrom: &later}, false},
		"at the ceiling":    {Assets{Max: 50, Used: 60, Ceiling: 60, RefusedFrom: &later}, true},
		"grace over":        {Assets{Max: 50, Used: 51, Ceiling: 60, RefusedFrom: &now}, true},
	} {
		if got := c.a.AdditionsRefused(now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
