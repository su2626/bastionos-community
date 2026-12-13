// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestReachable(t *testing.T) {
	office := func(p Policy) Policy {
		p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
		return p
	}
	nights := func(p Policy) Policy {
		p.TimeZone = "Europe/Paris"
		p.Schedule = []Window{{Days: []time.Weekday{time.Sunday}, Start: 0, End: 60}}
		return p
	}
	ended := func(p Policy) Policy {
		end := monday.Add(-time.Hour)
		p.ValidUntil = &end
		return p
	}
	r := req()
	cases := []struct {
		name        string
		policies    []Policy
		allowed     bool
		conditional bool
	}{
		{"nothing", nil, false, false},
		{"plain allow", []Policy{pol(1, EffectAllow)}, true, false},
		// Evaluate refuses it from 10.1.2.3 at 10:30; a report lists it.
		{"allow from the office only", []Policy{office(pol(1, EffectAllow))}, true, true},
		{"allow at night only", []Policy{nights(pol(1, EffectAllow))}, true, true},
		{"ended allow", []Policy{ended(pol(1, EffectAllow))}, false, false},
		{"plain deny wins", []Policy{pol(1, EffectAllow), pol(2, EffectDeny)}, false, false},
		{"conditional deny marks", []Policy{pol(1, EffectAllow), office(pol(2, EffectDeny))}, true, true},
		{"ended deny ignored", []Policy{pol(1, EffectAllow), ended(pol(2, EffectDeny))}, true, false},
		{"disabled allow", []Policy{func() Policy { p := pol(1, EffectAllow); p.Status = "disabled"; return p }()}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Reachable(c.policies, r, facts)
			if got.Allowed != c.allowed || got.Conditional != c.conditional {
				t.Fatalf("Reachable = %+v, want allowed %v conditional %v", got, c.allowed, c.conditional)
			}
			if got.Allowed && (len(got.Actions) == 0 || len(got.Policies) == 0) {
				t.Fatalf("allowed without actions or policies: %+v", got)
			}
		})
	}
	// A deny that takes one action away leaves the others, and the allow
	// stays the reason.
	p := pol(1, EffectAllow)
	got := Reachable([]Policy{p, acts(pol(2, EffectDeny), p.Actions[0])}, r, facts)
	if len(p.Actions) > 1 && (!got.Allowed || slices.Contains(got.Actions, p.Actions[0])) {
		t.Fatalf("partial deny: %+v", got)
	}
}
