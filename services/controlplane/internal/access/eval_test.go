// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

var (
	alice   = uuid.MustParse("00000000-0000-7000-8000-0000000000a1")
	ops     = uuid.MustParse("00000000-0000-7000-8000-0000000000b1")
	old     = uuid.MustParse("00000000-0000-7000-8000-0000000000b2") // a disabled group
	acct    = uuid.MustParse("00000000-0000-7000-8000-0000000000c1")
	asset   = uuid.MustParse("00000000-0000-7000-8000-0000000000d1")
	leaf    = uuid.MustParse("00000000-0000-7000-8000-0000000000e1")
	root    = uuid.MustParse("00000000-0000-7000-8000-0000000000e2")
	elsewhr = uuid.MustParse("00000000-0000-7000-8000-0000000000e3")
)

var facts = Facts{Asset: asset, Nodes: map[uuid.UUID]bool{leaf: true, root: true}, Groups: map[uuid.UUID]bool{ops: true, old: false}}

// Monday 2026-11-16 10:30 in Paris (09:30 UTC).
var monday = time.Date(2026, 11, 16, 9, 30, 0, 0, time.UTC)

func req() Request {
	return Request{User: alice, Account: acct, Protocol: "ssh", SourceIP: netip.MustParseAddr("10.1.2.3"), At: monday}
}

func pol(id byte, effect string) Policy {
	return Policy{ID: uuid.UUID{15: id}, Effect: effect, Status: StatusActive, TimeZone: "UTC", Users: []uuid.UUID{alice}, Accounts: []uuid.UUID{acct},
		Actions: DefaultActions(effect)}
}

func acts(p Policy, actions ...string) Policy {
	p.Actions = actions
	return p
}

func TestEvaluate(t *testing.T) {
	paris := func(p Policy) Policy {
		p.TimeZone = "Europe/Paris"
		p.Schedule = []Window{{Days: []time.Weekday{time.Monday}, Start: 10 * 60, End: 11 * 60}}
		return p
	}
	before, after := monday.Add(-time.Hour), monday.Add(time.Hour)
	cases := []struct {
		name     string
		policies []Policy
		req      func(Request) Request
		allowed  bool
		reason   string
	}{
		{"nothing", nil, nil, false, ReasonNoMatch},
		{"direct allow", []Policy{pol(1, EffectAllow)}, nil, true, ReasonAllowed},
		{"deny wins", []Policy{pol(1, EffectAllow), pol(2, EffectDeny)}, nil, false, ReasonDenied},
		{"disabled policy", []Policy{func() Policy { p := pol(1, EffectAllow); p.Status = StatusDisabled; return p }()}, nil, false, ReasonNoMatch},
		{"other user", []Policy{pol(1, EffectAllow)}, func(r Request) Request { r.User = uuid.New(); return r }, false, ReasonNoMatch},
		{"through a group", []Policy{func() Policy { p := pol(1, EffectAllow); p.Users = nil; p.Groups = []uuid.UUID{ops}; return p }()}, nil, true, ReasonAllowed},
		{"disabled group grants nothing", []Policy{func() Policy { p := pol(1, EffectAllow); p.Users = nil; p.Groups = []uuid.UUID{old}; return p }()}, nil, false, ReasonNoMatch},
		{"disabled group still denies", []Policy{pol(1, EffectAllow), func() Policy { p := pol(2, EffectDeny); p.Users = nil; p.Groups = []uuid.UUID{old}; return p }()}, nil, false, ReasonDenied},
		{"asset target", []Policy{func() Policy { p := pol(1, EffectAllow); p.Accounts = nil; p.Assets = []uuid.UUID{asset}; return p }()}, nil, true, ReasonAllowed},
		{"ancestor node", []Policy{func() Policy { p := pol(1, EffectAllow); p.Accounts = nil; p.Nodes = []uuid.UUID{root}; return p }()}, nil, true, ReasonAllowed},
		{"other node", []Policy{func() Policy { p := pol(1, EffectAllow); p.Accounts = nil; p.Nodes = []uuid.UUID{elsewhr}; return p }()}, nil, false, ReasonNoMatch},
		{"protocol listed", []Policy{func() Policy { p := pol(1, EffectAllow); p.Protocols = []string{"rdp", "ssh"}; return p }()}, nil, true, ReasonAllowed},
		{"protocol not listed", []Policy{func() Policy { p := pol(1, EffectAllow); p.Protocols = []string{"rdp"}; return p }()}, nil, false, ReasonNoMatch},
		{"inside window", []Policy{func() Policy { p := pol(1, EffectAllow); p.ValidFrom, p.ValidUntil = &before, &after; return p }()}, nil, true, ReasonAllowed},
		{"window over", []Policy{func() Policy { p := pol(1, EffectAllow); p.ValidUntil = &monday; return p }()}, nil, false, ReasonNoMatch},
		{"window not started", []Policy{func() Policy { p := pol(1, EffectAllow); p.ValidFrom = &after; return p }()}, nil, false, ReasonNoMatch},
		{"network matches", []Policy{func() Policy {
			p := pol(1, EffectAllow)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
			return p
		}()}, nil, true, ReasonAllowed},
		{"IPv4-mapped address", []Policy{func() Policy {
			p := pol(1, EffectAllow)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.MustParseAddr("::ffff:10.1.2.3"); return r }, true, ReasonAllowed},
		{"deny on a mapped network catches an IPv4 client", []Policy{pol(1, EffectAllow), func() Policy {
			p := pol(2, EffectDeny)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.MustParseAddr("::ffff:10.1.2.3"); return r }, false, ReasonDenied},
		{"deny on an IPv6 network holding the mapped range catches an IPv4 client", []Policy{pol(1, EffectAllow), func() Policy {
			p := pol(2, EffectDeny)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("::/0")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.MustParseAddr("10.1.2.3"); return r }, false, ReasonDenied},
		{"deny on a network catches a zoned client address", []Policy{pol(1, EffectAllow), func() Policy {
			p := pol(2, EffectDeny)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("fe80::/10")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.MustParseAddr("fe80::1%eth0"); return r }, false, ReasonDenied},
		{"network does not match", []Policy{func() Policy {
			p := pol(1, EffectAllow)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
			return p
		}()}, nil, false, ReasonNoMatch},
		{"unknown address: allow with networks does not apply", []Policy{func() Policy {
			p := pol(1, EffectAllow)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.Addr{}; return r }, false, ReasonNoMatch},
		{"unknown address: deny with networks applies", []Policy{pol(1, EffectAllow), func() Policy {
			p := pol(2, EffectDeny)
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
			return p
		}()},
			func(r Request) Request { r.SourceIP = netip.Addr{}; return r }, false, ReasonDenied},
		{"schedule in the policy's zone", []Policy{paris(pol(1, EffectAllow))}, nil, true, ReasonAllowed},
		{"outside schedule", []Policy{paris(pol(1, EffectAllow))}, func(r Request) Request { r.At = r.At.Add(time.Hour); return r }, false, ReasonNoMatch},
		{"unknown zone: allow does not apply", []Policy{func() Policy { p := paris(pol(1, EffectAllow)); p.TimeZone = "Nowhere/Land"; return p }()}, nil, false, ReasonNoMatch},
		{"unknown zone: deny applies", []Policy{pol(1, EffectAllow), func() Policy { p := paris(pol(2, EffectDeny)); p.TimeZone = "Nowhere/Land"; return p }()}, nil, false, ReasonDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := req()
			if c.req != nil {
				r = c.req(r)
			}
			d := Evaluate(c.policies, r, facts)
			if d.Allowed != c.allowed || d.Reason != c.reason {
				t.Fatalf("got %+v, want allowed=%v reason=%s", d, c.allowed, c.reason)
			}
		})
	}
	// The deciding policies: the denies only, when one matches.
	d0 := Evaluate([]Policy{pol(1, EffectAllow)}, req(), facts)
	if !slices.Equal(d0.Actions, []string{ActionConnect}) {
		t.Fatalf("default allow actions %v", d0.Actions)
	}
	d := Evaluate([]Policy{pol(3, EffectAllow), pol(2, EffectDeny), pol(1, EffectDeny)}, req(), facts)
	if len(d.Policies) != 2 || d.Policies[0] != pol(1, "").ID || d.Policies[1] != pol(2, "").ID {
		t.Fatalf("policies %v", d.Policies)
	}
}

func TestEvaluateActions(t *testing.T) {
	all := []string{ActionConnect, ActionDownload, ActionUpload}
	for _, c := range []struct {
		name     string
		policies []Policy
		allowed  bool
		actions  []string
		cited    []byte
	}{
		{"allows add up", []Policy{acts(pol(1, EffectAllow), ActionConnect), acts(pol(2, EffectAllow), ActionUpload, ActionDownload)}, true, all, []byte{1, 2}},
		{"transfers only", []Policy{acts(pol(1, EffectAllow), ActionDownload)}, true, []string{ActionDownload}, []byte{1}},
		{"a deny takes uploads away", []Policy{acts(pol(1, EffectAllow), all...), acts(pol(2, EffectDeny), ActionUpload)}, true,
			[]string{ActionConnect, ActionDownload}, []byte{1, 2}},
		{"a deny of what was not granted is not cited", []Policy{pol(1, EffectAllow), acts(pol(2, EffectDeny), ActionUpload)}, true,
			[]string{ActionConnect}, []byte{1}},
		{"a deny of shells leaves transfers", []Policy{acts(pol(1, EffectAllow), all...), acts(pol(2, EffectDeny), ActionConnect)}, true,
			[]string{ActionDownload, ActionUpload}, []byte{1, 2}},
		{"nothing left denies", []Policy{pol(1, EffectAllow), acts(pol(2, EffectDeny), ActionConnect)}, false, []string{}, []byte{2}},
		{"a partial deny alone denies", []Policy{acts(pol(2, EffectDeny), ActionUpload)}, false, []string{}, []byte{2}},
		{"a full deny wins", []Policy{acts(pol(1, EffectAllow), all...), pol(2, EffectDeny)}, false, []string{}, []byte{2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := Evaluate(c.policies, req(), facts)
			if d.Allowed != c.allowed || !slices.Equal(d.Actions, c.actions) {
				t.Fatalf("got %+v, want allowed=%v actions=%v", d, c.allowed, c.actions)
			}
			want := make([]uuid.UUID, 0, len(c.cited))
			for _, id := range c.cited {
				want = append(want, uuid.UUID{15: id})
			}
			if !slices.Equal(d.Policies, want) {
				t.Fatalf("cited %v, want %v", d.Policies, want)
			}
		})
	}
}

// subset reports whether every action of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// randomPolicy draws a policy over a small universe, so that matches are
// frequent.
func randomPolicy(r *rand.Rand, id byte) Policy {
	pick := func(from []uuid.UUID) []uuid.UUID {
		var out []uuid.UUID
		for _, v := range from {
			if r.IntN(3) == 0 {
				out = append(out, v)
			}
		}
		return out
	}
	p := Policy{ID: uuid.UUID{15: id}, Effect: []string{EffectAllow, EffectDeny}[r.IntN(2)], Status: StatusActive, TimeZone: "UTC"}
	if r.IntN(8) == 0 {
		p.Status = StatusDisabled
	}
	for _, a := range AllActions {
		if r.IntN(2) == 0 {
			p.Actions = append(p.Actions, a)
		}
	}
	if len(p.Actions) == 0 {
		p.Actions = DefaultActions(p.Effect)
	}
	p.Users = pick([]uuid.UUID{alice, {15: 0xf0}})
	p.Groups = pick([]uuid.UUID{ops, old})
	p.Accounts = pick([]uuid.UUID{acct, {15: 0xf1}})
	p.Assets = pick([]uuid.UUID{asset})
	p.Nodes = pick([]uuid.UUID{leaf, root, elsewhr})
	for _, c := range []func(*Policy){
		func(p *Policy) { p.Protocols = []string{[]string{"ssh", "rdp"}[r.IntN(2)]} },
		func(p *Policy) {
			p.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix([]string{"10.0.0.0/8", "192.168.0.0/16"}[r.IntN(2)])}
		},
		func(p *Policy) {
			from := monday.Add(time.Duration(r.IntN(5)-2) * time.Hour)
			p.ValidFrom = &from
		},
		func(p *Policy) {
			until := monday.Add(time.Duration(r.IntN(5)-2) * time.Hour)
			p.ValidUntil = &until
		},
		func(p *Policy) {
			start := r.IntN(24) * 60
			p.Schedule = []Window{{Days: []time.Weekday{time.Weekday(r.IntN(7))}, Start: start, End: start + 60 + r.IntN(600)}}
		},
	} {
		if r.IntN(3) == 0 {
			c(&p)
		}
	}
	return p
}

func randomRequest(r *rand.Rand) Request {
	q := req()
	if r.IntN(4) == 0 {
		q.Protocol = "rdp"
	}
	switch r.IntN(4) {
	case 0:
		q.SourceIP = netip.Addr{}
	case 1:
		q.SourceIP = netip.MustParseAddr("192.168.1.1")
	}
	q.At = monday.Add(time.Duration(r.IntN(7*24)) * time.Hour)
	return q
}

// narrow adds one condition to p (or makes it apply to less).
func narrow(r *rand.Rand, p Policy) Policy {
	switch r.IntN(5) {
	case 0:
		if len(p.Protocols) == 0 {
			p.Protocols = []string{[]string{"ssh", "rdp"}[r.IntN(2)]}
		}
	case 1:
		// Replace each network by its intersection with 10.0.0.0/16.
		narrower := netip.MustParsePrefix("10.0.0.0/16")
		var out []netip.Prefix
		for _, c := range p.SourceCIDRs {
			if c.Overlaps(narrower) {
				out = append(out, narrower)
				if c.Bits() > narrower.Bits() {
					out[len(out)-1] = c
				}
			}
		}
		if len(p.SourceCIDRs) == 0 {
			out = []netip.Prefix{narrower}
		} else if out == nil {
			p.Status = StatusDisabled
			out = p.SourceCIDRs
		}
		p.SourceCIDRs = out
	case 2:
		from := monday.Add(time.Duration(r.IntN(7*24)) * time.Hour)
		if p.ValidFrom == nil || from.After(*p.ValidFrom) {
			p.ValidFrom = &from
		}
	case 3:
		p.Status = StatusDisabled
	case 4:
		start := r.IntN(23) * 60
		w := Window{Days: []time.Weekday{time.Weekday(r.IntN(7))}, Start: start, End: start + 60}
		if len(p.Schedule) == 0 {
			p.Schedule = []Window{w}
		} else {
			// Narrow every existing window to its intersection with w.
			var out []Window
			for _, e := range p.Schedule {
				for _, d := range e.Days {
					if d == w.Days[0] && max(e.Start, w.Start) < min(e.End, w.End) {
						out = append(out, Window{Days: []time.Weekday{d}, Start: max(e.Start, w.Start), End: min(e.End, w.End)})
					}
				}
			}
			if out == nil {
				p.Status = StatusDisabled
			}
			p.Schedule = out
		}
	}
	return p
}

// Properties of ADR-0006: deny always wins, and no condition widens
// access.
func TestEvaluateProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		n := r.IntN(6)
		ps := make([]Policy, 0, n+1)
		for j := range n {
			ps = append(ps, randomPolicy(r, byte(j+1)))
		}
		q := randomRequest(r)
		d := Evaluate(ps, q, facts)

		// A deny that matches on its own always decides.
		deny := pol(0xee, EffectDeny)
		if !Evaluate([]Policy{deny}, q, facts).Allowed && Evaluate([]Policy{deny}, q, facts).Reason == ReasonDenied {
			if got := Evaluate(append(append([]Policy(nil), ps...), deny), q, facts); got.Allowed || got.Reason != ReasonDenied {
				t.Fatalf("case %d: a matching deny did not win: %+v", i, got)
			}
		}
		// A denied connection cites denies only; an allowed one grants
		// actions of the allows it cites, and none that a cited deny takes.
		if d.Allowed != (len(d.Actions) > 0) {
			t.Fatalf("case %d: decision %+v", i, d)
		}
		var granted []string
		for _, id := range d.Policies {
			for _, p := range ps {
				if p.ID != id {
					continue
				}
				switch {
				case !d.Allowed && p.Effect == EffectAllow:
					t.Fatalf("case %d: denial %+v cites an allow", i, d)
				case d.Allowed && p.Effect == EffectAllow:
					granted = append(granted, p.Actions...)
				case d.Allowed:
					for _, a := range p.Actions {
						if slices.Contains(d.Actions, a) {
							t.Fatalf("case %d: %+v grants %s that a cited deny takes", i, d, a)
						}
					}
				}
			}
		}
		if !subset(d.Actions, granted) {
			t.Fatalf("case %d: %+v grants actions no cited allow grants", i, d)
		}
		if n == 0 {
			continue
		}
		// Narrowing an allow never grants more; narrowing a deny never
		// takes access away.
		k := r.IntN(n)
		narrowed := append([]Policy(nil), ps...)
		narrowed[k] = narrow(r, narrowed[k])
		after := Evaluate(narrowed, q, facts)
		switch ps[k].Effect {
		case EffectAllow:
			if !subset(after.Actions, d.Actions) {
				t.Fatalf("case %d: narrowing allow %+v into %+v widened access", i, ps[k], narrowed[k])
			}
		case EffectDeny:
			if !subset(d.Actions, after.Actions) {
				t.Fatalf("case %d: narrowing deny %+v into %+v narrowed access", i, ps[k], narrowed[k])
			}
		}
		// Removing an allow never grants; removing a deny never takes
		// anything away. Fewer actions on an allow never grant more.
		removed := append(append([]Policy(nil), ps[:k]...), ps[k+1:]...)
		without := Evaluate(removed, q, facts)
		if ps[k].Effect == EffectAllow && !subset(without.Actions, d.Actions) {
			t.Fatalf("case %d: removing an allow granted access", i)
		}
		if ps[k].Effect == EffectDeny && !subset(d.Actions, without.Actions) {
			t.Fatalf("case %d: removing a deny took access away", i)
		}
		if ps[k].Effect == EffectAllow && len(ps[k].Actions) > 1 {
			fewer := append([]Policy(nil), ps...)
			fewer[k].Actions = ps[k].Actions[1:]
			if got := Evaluate(fewer, q, facts); !subset(got.Actions, d.Actions) {
				t.Fatalf("case %d: an allow with fewer actions granted more", i)
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	base := func() Input {
		return Input{Name: "ops", Effect: EffectAllow, Users: []uuid.UUID{alice}, Accounts: []uuid.UUID{acct}}
	}
	p, err := Input{
		Name: " ops ", Effect: EffectDeny, Users: []uuid.UUID{alice}, Nodes: []uuid.UUID{root, leaf},
		Protocols: []string{"ssh", "rdp"}, SourceCIDRs: []string{"10.1.2.3/8", "10.0.0.0/8", "2001:db8::1/32", "::ffff:10.9.9.9/104"},
		TimeZone: "Europe/Paris", Schedule: []Window{{Days: []time.Weekday{time.Friday, time.Monday}, Start: 8 * 60, End: 24 * 60}},
	}.normalize()
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "ops" || p.Nodes[0] != leaf || p.Protocols[0] != "rdp" || len(p.SourceCIDRs) != 2 ||
		p.SourceCIDRs[0].String() != "10.0.0.0/8" || p.SourceCIDRs[1].String() != "2001:db8::/32" || p.Schedule[0].Days[0] != time.Monday {
		t.Fatalf("normalized %+v", p)
	}
	from, until := monday, monday.Add(-time.Second)
	for name, mod := range map[string]func(*Input){
		"no name":          func(in *Input) { in.Name = "" },
		"control char":     func(in *Input) { in.Name = "a\nb" },
		"bad effect":       func(in *Input) { in.Effect = "maybe" },
		"bad status":       func(in *Input) { in.Status = "paused" },
		"no subject":       func(in *Input) { in.Users = nil },
		"no target":        func(in *Input) { in.Accounts = nil },
		"duplicate":        func(in *Input) { in.Users = []uuid.UUID{alice, alice} },
		"nil id":           func(in *Input) { in.Groups = []uuid.UUID{uuid.Nil} },
		"too many":         func(in *Input) { in.Users = make([]uuid.UUID, MaxSubjects+1) },
		"bad protocol":     func(in *Input) { in.Protocols = []string{"SSH"} },
		"repeated proto":   func(in *Input) { in.Protocols = []string{"ssh", "ssh"} },
		"bad network":      func(in *Input) { in.SourceCIDRs = []string{"10.0.0.0"} },
		"window backwards": func(in *Input) { in.ValidFrom, in.ValidUntil = &from, &until },
		"local zone":       func(in *Input) { in.TimeZone = "Local" },
		"unknown zone":     func(in *Input) { in.TimeZone = "Mars/Olympus" },
		"empty days":       func(in *Input) { in.Schedule = []Window{{Start: 0, End: 60}} },
		"start after end":  func(in *Input) { in.Schedule = []Window{{Days: []time.Weekday{time.Monday}, Start: 600, End: 540}} },
		"past midnight":    func(in *Input) { in.Schedule = []Window{{Days: []time.Weekday{time.Monday}, Start: 0, End: 24*60 + 1}} },
		"repeated day": func(in *Input) {
			in.Schedule = []Window{{Days: []time.Weekday{time.Monday, time.Monday}, Start: 0, End: 60}}
		},
	} {
		in := base()
		mod(&in)
		if _, err := in.normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, s := range []string{"00:00", "23:59", "24:00"} {
		if m, ok := ParseMinute(s); !ok || FormatMinute(m) != s {
			t.Errorf("%s: %d %v", s, m, ok)
		}
	}
	for _, s := range []string{"24:01", "7:00", "12:60", "ab:cd", "-1:00"} {
		if _, ok := ParseMinute(s); ok {
			t.Errorf("%s accepted", s)
		}
	}
}

// An allowed decision ends with the earliest end of the allows that
// matched; a deny's end and a denied decision bound nothing.
func TestEvaluateUntil(t *testing.T) {
	soon, later := monday.Add(15*time.Minute), monday.Add(2*time.Hour)
	bounded := func(id byte, effect string, until time.Time) Policy {
		p := pol(id, effect)
		p.ValidUntil = &until
		return p
	}
	if d := Evaluate([]Policy{pol(1, EffectAllow)}, req(), facts); !d.Allowed || d.Until != nil {
		t.Errorf("unbounded allow: %+v", d)
	}
	if d := Evaluate([]Policy{bounded(1, EffectAllow, soon)}, req(), facts); !d.Allowed || d.Until == nil || !d.Until.Equal(soon) {
		t.Errorf("bounded allow: %+v", d)
	}
	d := Evaluate([]Policy{bounded(1, EffectAllow, later), bounded(2, EffectAllow, soon), pol(3, EffectAllow),
		acts(bounded(4, EffectDeny, monday.Add(time.Minute)), ActionUpload)}, req(), facts)
	if !d.Allowed || d.Until == nil || !d.Until.Equal(soon) {
		t.Errorf("earliest allow: %+v", d)
	}
	if d := Evaluate([]Policy{bounded(1, EffectAllow, soon), pol(2, EffectDeny)}, req(), facts); d.Allowed || d.Until != nil {
		t.Errorf("denied: %+v", d)
	}
}

// TestEvaluateEnds covers ADR-0127: the access ends with the last allow
// that grants it, and never when one of them has no end.
func TestEvaluateEnds(t *testing.T) {
	soon, later := monday.Add(24*time.Hour), monday.Add(72*time.Hour)
	bounded := func(id byte, until time.Time, actions ...string) Policy {
		p := pol(id, EffectAllow)
		p.ValidUntil = &until
		if len(actions) > 0 {
			p.Actions = actions
		}
		return p
	}
	if d := Evaluate([]Policy{bounded(1, soon), bounded(2, later)}, req(), facts); d.Ends == nil || !d.Ends.Equal(later) || !d.Until.Equal(soon) {
		t.Errorf("two bounded allows: %+v", d)
	}
	if d := Evaluate([]Policy{bounded(1, soon), pol(2, EffectAllow)}, req(), facts); d.Ends != nil {
		t.Errorf("an allow without end: %+v", d)
	}
	// An allow whose every action a deny takes away does not extend it.
	d := Evaluate([]Policy{bounded(1, soon), bounded(2, later, ActionUpload), acts(pol(3, EffectDeny), ActionUpload)}, req(), facts)
	if !d.Allowed || d.Ends == nil || !d.Ends.Equal(soon) {
		t.Errorf("allow emptied by a deny: %+v", d)
	}
}

// TestEvaluateConfirm: the allows that grant an action merge their
// reviewers and keep the longest wait (ADR-0138); a deny or an allow
// whose actions were all taken away asks for nothing.
func TestEvaluateConfirm(t *testing.T) {
	carol, dave := uuid.UUID{15: 0xc}, uuid.UUID{15: 0xd}
	plain := pol(1, EffectAllow)
	if d := Evaluate([]Policy{plain}, req(), facts); !d.Allowed || d.Confirm != nil {
		t.Fatalf("plain: %+v", d)
	}
	a := pol(2, EffectAllow)
	a.ConfirmUsers, a.ConfirmMinutes = []uuid.UUID{carol}, 5
	b := pol(3, EffectAllow)
	b.ConfirmUsers, b.ConfirmGroups, b.ConfirmMinutes = []uuid.UUID{dave, carol}, []uuid.UUID{ops}, 12
	d := Evaluate([]Policy{plain, a, b}, req(), facts)
	if !d.Allowed || d.Confirm == nil || d.Confirm.Minutes != 12 || len(d.Confirm.Users) != 2 || len(d.Confirm.Groups) != 1 ||
		len(d.Confirm.Policies) != 2 {
		t.Fatalf("merged: %+v %+v", d, d.Confirm)
	}
	// An allow of files only, whose actions a deny takes away, asks none.
	files := pol(4, EffectAllow)
	files.Actions = []string{ActionDownload}
	files.ConfirmUsers, files.ConfirmMinutes = []uuid.UUID{carol}, 5
	deny := pol(5, EffectDeny)
	deny.Actions = []string{ActionDownload}
	if d := Evaluate([]Policy{plain, files, deny}, req(), facts); !d.Allowed || d.Confirm != nil {
		t.Fatalf("taken away: %+v", d)
	}
	// A disabled one asks none.
	a.Status = StatusDisabled
	if d := Evaluate([]Policy{plain, a}, req(), facts); d.Confirm != nil {
		t.Fatalf("disabled: %+v", d)
	}
}
