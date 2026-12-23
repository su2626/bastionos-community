// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"net/netip"
	"testing"

	"github.com/google/uuid"
)

func TestNormalizeFilter(t *testing.T) {
	bad := []Filter{
		{{Attr: "shoe_size", Op: OpEquals, Values: []string{"42"}}},
		{{Attr: AttrUsername, Op: "like", Values: []string{"a"}}},
		{{Attr: AttrUsername, Op: OpEquals}},
		{{Attr: AttrUsername, Op: OpRegex, Values: []string{"("}}},
		{{Attr: AttrUsername, Op: OpInNetwork, Values: []string{"10.0.0.0/8"}}},
		{{Attr: AttrUsername, Op: OpEquals, Values: []string{"a", "a"}}},
	}
	for i, f := range bad {
		if _, err := NormalizeFilter(f, UserAttrs); err == nil {
			t.Errorf("%d: accepted", i)
		}
	}
	if _, err := NormalizeFilter(Filter{{Attr: AttrName, Op: OpEquals, Values: []string{"x"}}}, UserAttrs); err == nil {
		t.Error("an asset attribute in a user filter")
	}
	f, err := NormalizeFilter(Filter{{Attr: AttrAddress, Op: OpInNetwork, Values: []string{" 10.0.0.0/8 ", "192.168.1.10-192.168.1.20"}}}, AssetAttrs)
	if err != nil || f[0].Values[0] != "10.0.0.0/8" {
		t.Fatalf("got %v %v", f, err)
	}
	raw, _ := EncodeFilter(f)
	back, err := DecodeFilter(raw)
	if err != nil || len(back) != 1 || back[0].Op != OpInNetwork {
		t.Fatalf("round trip: %v %v", back, err)
	}
}

func TestFilterMatch(t *testing.T) {
	user := userAttrs("jdupont", "Jean Dupont", "jean@example.com", []string{"DBA", "Ops"})
	target := TargetAttrs("root", "srv-db-01", "192.168.1.15", "linux", []string{"env=prod", "pci"}, []string{"Paris", "Production"})
	cases := []struct {
		name string
		f    Filter
		a    Attrs
		want bool
	}{
		{"equals ignores case", Filter{{AttrGroup, OpEquals, []string{"dba"}}}, user, true},
		{"not equals", Filter{{AttrGroup, OpNotEquals, []string{"dba"}}}, user, false},
		{"not equals other", Filter{{AttrGroup, OpNotEquals, []string{"interns"}}}, user, true},
		{"contains", Filter{{AttrEmail, OpContains, []string{"@EXAMPLE."}}}, user, true},
		{"starts with", Filter{{AttrUsername, OpStartsWith, []string{"j"}}}, user, true},
		{"ends with", Filter{{AttrName, OpEndsWith, []string{"-01"}}}, target, true},
		{"regex keeps case", Filter{{AttrName, OpRegex, []string{"^SRV-"}}}, target, false},
		{"regex", Filter{{AttrName, OpRegex, []string{"^srv-(db|web)-"}}}, target, true},
		{"network", Filter{{AttrAddress, OpInNetwork, []string{"192.168.1.0/24"}}}, target, true},
		{"range", Filter{{AttrAddress, OpInNetwork, []string{"192.168.1.10-192.168.1.14"}}}, target, false},
		{"tag", Filter{{AttrTag, OpEquals, []string{"env=prod"}}}, target, true},
		{"node above", Filter{{AttrNode, OpEquals, []string{"production"}}}, target, true},
		{"all must hold", Filter{{AttrPlatform, OpEquals, []string{"linux"}}, {AttrAccount, OpEquals, []string{"postgres"}}}, target, false},
		{"missing attribute", Filter{{AttrEmail, OpEquals, []string{"x"}}}, Attrs{}, false},
	}
	for _, c := range cases {
		if got := c.f.Match(c.a); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestRanges(t *testing.T) {
	for _, s := range []string{"10.0.0.9-10.0.0.1", "10.0.0.1-::1", "10.0.0.1", "a-b"} {
		if _, err := ParseRange(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	r, err := ParseRange(" 10.0.0.1 - 10.0.0.50 ")
	if err != nil || r.String() != "10.0.0.1-10.0.0.50" {
		t.Fatalf("got %v %v", r, err)
	}
	in, out := netip.MustParseAddr("10.0.0.50"), netip.MustParseAddr("10.0.0.51")
	if !FromAddress(nil, []Range{r}, in) || FromAddress(nil, []Range{r}, out) {
		t.Error("range bounds")
	}
	if !FromAddress(nil, nil, out) {
		t.Error("no networks and no ranges: any address")
	}
}

func TestEvaluateBroadForms(t *testing.T) {
	f := facts
	f.User = userAttrs("alice", "Alice", "", []string{"Ops"})
	f.UserAll = userAttrs("alice", "Alice", "", []string{"Ops", "Old"})
	f.Target = TargetAttrs("root", "srv-db-01", "10.0.0.5", "linux", nil, []string{"Production"})
	broad := func(id byte, effect string) Policy {
		p := pol(id, effect)
		p.Users, p.Accounts, p.AllUsers, p.AllAssets = nil, nil, true, true
		return p
	}
	cases := []struct {
		name     string
		policies []Policy
		allowed  bool
	}{
		{"all users, all assets", []Policy{broad(1, EffectAllow)}, true},
		{"user filter", []Policy{func() Policy {
			p := broad(1, EffectAllow)
			p.AllUsers, p.UserFilter = false, Filter{{AttrGroup, OpEquals, []string{"ops"}}}
			return p
		}()}, true},
		{"user filter on a disabled group grants nothing", []Policy{func() Policy {
			p := broad(1, EffectAllow)
			p.AllUsers, p.UserFilter = false, Filter{{AttrGroup, OpEquals, []string{"old"}}}
			return p
		}()}, false},
		{"user filter on a disabled group still denies", []Policy{broad(1, EffectAllow), func() Policy {
			p := broad(2, EffectDeny)
			p.AllUsers, p.UserFilter = false, Filter{{AttrGroup, OpEquals, []string{"old"}}}
			return p
		}()}, false},
		{"asset filter", []Policy{func() Policy {
			p := broad(1, EffectAllow)
			p.AllAssets, p.AssetFilter = false, Filter{{AttrNode, OpEquals, []string{"production"}}}
			return p
		}()}, true},
		{"account names", []Policy{func() Policy { p := broad(1, EffectAllow); p.AccountNames = []string{"postgres"}; return p }()}, false},
		{"account names match", []Policy{func() Policy { p := broad(1, EffectAllow); p.AccountNames = []string{"ROOT"}; return p }()}, true},
		{"higher priority allow wins over a later deny", []Policy{
			func() Policy { p := broad(1, EffectAllow); p.Priority = 10; return p }(),
			func() Policy { p := broad(2, EffectDeny); p.Priority = 20; return p }(),
		}, true},
		{"deny of the same priority wins", []Policy{broad(1, EffectAllow), broad(2, EffectDeny)}, false},
		{"higher priority deny", []Policy{
			func() Policy { p := broad(1, EffectAllow); p.Priority = 90; return p }(),
			func() Policy { p := broad(2, EffectDeny); p.Priority = 5; return p }(),
		}, false},
		{"other user excluded by filter", []Policy{func() Policy {
			p := broad(1, EffectAllow)
			p.AllUsers, p.UserFilter = false, Filter{{AttrUsername, OpEquals, []string{"bob"}}}
			return p
		}()}, false},
	}
	for _, c := range cases {
		d := Evaluate(c.policies, req(), f)
		if d.Allowed != c.allowed {
			t.Errorf("%s: allowed=%v reason=%s", c.name, d.Allowed, d.Reason)
		}
	}
	// Without the target's attributes, names of accounts never match an
	// allow.
	p := broad(1, EffectAllow)
	p.AccountNames = []string{"root"}
	if d := Evaluate([]Policy{p}, req(), facts); d.Allowed {
		t.Error("account names without the target's attributes")
	}
	_ = uuid.Nil
}

func TestNormalizePolicyForms(t *testing.T) {
	base := Input{Name: "p", Effect: EffectAllow, AllUsers: true, AllAssets: true}
	if _, err := base.normalize(); err != nil {
		t.Fatalf("all users, all assets: %v", err)
	}
	both := base
	both.Users = []uuid.UUID{alice}
	if _, err := both.normalize(); err == nil {
		t.Error("all users and named users")
	}
	none := base
	none.AllUsers = false
	if _, err := none.normalize(); err == nil {
		t.Error("no subjects")
	}
	prio := base
	prio.Priority = 1001
	if _, err := prio.normalize(); err == nil {
		t.Error("priority 1001")
	}
}
