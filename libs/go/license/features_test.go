// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"errors"
	"slices"
	"testing"
)

func TestEditionTiers(t *testing.T) {
	for e, want := range map[Edition]Edition{
		EditionCommunity: EditionCommunity, EditionBasic: EditionBasic, EditionStandard: EditionStandard,
		EditionUltimate: EditionUltimate, EditionPro: EditionBasic, EditionBusiness: EditionStandard,
		EditionEnterprise: EditionUltimate, "gold": EditionCommunity,
	} {
		if got := e.Tier(); got != want {
			t.Errorf("%s: tier %s, want %s", e, got, want)
		}
	}
	if !EditionStandard.AtLeast(EditionBasic) || EditionBasic.AtLeast(EditionStandard) || !EditionEnterprise.AtLeast(EditionUltimate) {
		t.Error("AtLeast")
	}
}

func TestFeatures(t *testing.T) {
	if got := Features(EditionCommunity); len(got) != 0 {
		t.Errorf("community opens %v", got)
	}
	basic := Features(EditionBasic)
	if !slices.Contains(basic, FeatureSSO) || !slices.Contains(basic, FeatureBranding) || slices.Contains(basic, FeatureMultiOrg) {
		t.Errorf("basic: %v", basic)
	}
	std := Features(EditionStandard)
	if !slices.Contains(std, FeatureSSO) || !slices.Contains(std, FeatureSupervision) || slices.Contains(std, FeatureActiveActive) {
		t.Errorf("standard: %v", std)
	}
	if got := Features(EditionUltimate); len(got) != len(featureEdition) {
		t.Errorf("ultimate: %v", got)
	}
	if !slices.Equal(Features(EditionEnterprise), Features(EditionUltimate)) {
		t.Error("legacy enterprise is not ultimate")
	}
	if EditionUltimate.Opens("teleport") {
		t.Error("unknown feature opened")
	}
}

func editionPayload(e Edition) Payload {
	p := proPayload()
	p.Edition, p.MaxAssets, p.InstanceBinding = e, EditionMaxAssets[e], "11111111-2222-3333-4444-555555555555"
	p.SeatPacks, p.IncludedPrivilegedUsers, p.TotalPrivilegedUsers = nil, 0, 0
	return p
}

func TestEditionPayloads(t *testing.T) {
	for _, e := range []Edition{EditionBasic, EditionStandard, EditionUltimate} {
		p := editionPayload(e)
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	for name, p := range map[string]Payload{
		"negative cap":  func() Payload { p := editionPayload(EditionBasic); p.MaxAssets = -1; return p }(),
		"cap too large": func() Payload { p := editionPayload(EditionStandard); p.MaxAssets = MaxAssetsCap + 1; return p }(),
		"community capped": func() Payload {
			p := editionPayload(EditionBasic)
			p.Edition, p.InstanceBinding, p.MaxAssets = EditionCommunity, "", 10
			return p
		}(),
		"unbound":       func() Payload { p := editionPayload(EditionStandard); p.InstanceBinding = ""; return p }(),
		"legacy capped": func() Payload { p := proPayload(); p.MaxAssets = 50; return p }(),
	} {
		if err := p.Validate(); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestChosenAssetCap: a Basic, Standard or Ultimate license may sign a cap
// other than its edition's (ADR-0159).
func TestChosenAssetCap(t *testing.T) {
	for _, c := range []struct {
		e   Edition
		cap int
	}{{EditionBasic, 51}, {EditionBasic, 0}, {EditionStandard, 0}, {EditionStandard, 1200}, {EditionUltimate, 10}, {EditionUltimate, MaxAssetsCap}} {
		p := editionPayload(c.e)
		p.MaxAssets = c.cap
		if err := p.Validate(); err != nil {
			t.Errorf("%s %d: %v", c.e, c.cap, err)
		}
		if p.AssetCap() != c.cap {
			t.Errorf("%s %d: AssetCap %d", c.e, c.cap, p.AssetCap())
		}
	}
}

func TestMaxAssetsIsSigned(t *testing.T) {
	reg := mustRegistry(t)
	doc, err := signLicense(ctx, editionPayload(EditionBasic), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyLicense(doc, reg, issuedAt)
	if err != nil || v.Payload.MaxAssets != 50 || v.Payload.Edition != EditionBasic {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestAssetCap(t *testing.T) {
	for _, c := range []struct {
		p    Payload
		want int
	}{
		{Payload{Edition: EditionCommunity}, 0},
		{Payload{Edition: EditionBasic, MaxAssets: 50}, 50},
		{Payload{Edition: EditionStandard, MaxAssets: 500}, 500},
		{Payload{Edition: EditionUltimate}, 0},
		{Payload{Edition: EditionPro}, 50},
		{Payload{Edition: EditionBusiness}, 500},
	} {
		if got := c.p.AssetCap(); got != c.want {
			t.Errorf("%s: AssetCap() = %d, want %d", c.p.Edition, got, c.want)
		}
	}
}
