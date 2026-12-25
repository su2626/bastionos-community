// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// Attribute filters (ADR-0160): a rule names its users, or its targets, by
// what they are rather than by name. A filter is a list of conditions that
// must all hold; each condition holds when one value of the attribute
// meets the operator with one of the condition's values. An empty filter
// names nothing by itself: the rule's other forms decide.

// Attributes of a user.
const (
	AttrUsername    = "username"
	AttrDisplayName = "display_name"
	AttrEmail       = "email"
	AttrGroup       = "group" // the name of a group the user belongs to
)

// Attributes of a target (an account on an asset).
const (
	AttrName     = "name"     // the asset's name
	AttrAddress  = "address"  // the asset's address
	AttrPlatform = "platform" // linux, windows, postgresql…
	AttrTag      = "tag"      // a tag of the asset, "key=value" or "key"
	AttrNode     = "node"     // the name of the asset's node or of one of its parents
	AttrAccount  = "account"  // the account's username
)

// UserAttrs and AssetAttrs are the attributes a filter of each kind takes.
var (
	UserAttrs  = []string{AttrDisplayName, AttrEmail, AttrGroup, AttrUsername}
	AssetAttrs = []string{AttrAccount, AttrAddress, AttrName, AttrNode, AttrPlatform, AttrTag}
)

// Operators.
const (
	OpEquals     = "equals"
	OpNotEquals  = "not_equals"
	OpContains   = "contains"
	OpStartsWith = "starts_with"
	OpEndsWith   = "ends_with"
	OpRegex      = "regex"
	OpInNetwork  = "in_network" // address only: networks or ranges
)

// Ops lists the operators.
var Ops = []string{OpContains, OpEndsWith, OpEquals, OpInNetwork, OpNotEquals, OpRegex, OpStartsWith}

// Filter limits, matching the API contract and the database.
const (
	MaxConditions     = 10
	MaxConditionVals  = 20
	MaxConditionValue = 256
)

// Condition is one test of a filter.
type Condition struct {
	Attr   string   `json:"attr"`
	Op     string   `json:"op"`
	Values []string `json:"values"`
}

// Filter is a list of conditions that must all hold; empty is no filter.
type Filter []Condition

// Attrs are the values of the attributes of a user or a target.
type Attrs map[string][]string

// ErrFilter refuses a filter that is not well formed.
var ErrFilter = errors.New("invalid attribute filter")

// NormalizeFilter checks f against the attributes allowed and returns it
// in canonical form (trimmed values, never nil).
func NormalizeFilter(f Filter, allowed []string) (Filter, error) {
	if len(f) > MaxConditions {
		return nil, ErrFilter
	}
	out := Filter{}
	for _, c := range f {
		if !slices.Contains(allowed, c.Attr) || !slices.Contains(Ops, c.Op) ||
			len(c.Values) == 0 || len(c.Values) > MaxConditionVals ||
			(c.Op == OpInNetwork && c.Attr != AttrAddress) {
			return nil, ErrFilter
		}
		vals := make([]string, 0, len(c.Values))
		for _, v := range c.Values {
			v = strings.TrimSpace(v)
			if v == "" || len(v) > MaxConditionValue || strings.ContainsFunc(v, unicode.IsControl) || slices.Contains(vals, v) {
				return nil, ErrFilter
			}
			switch c.Op {
			case OpRegex:
				if _, err := regexp.Compile(v); err != nil {
					return nil, ErrFilter
				}
			case OpInNetwork:
				if _, ok := parseNetwork(v); !ok {
					return nil, ErrFilter
				}
			}
			vals = append(vals, v)
		}
		out = append(out, Condition{Attr: c.Attr, Op: c.Op, Values: vals})
	}
	return out, nil
}

// EncodeFilter is the stored (and API) form of a filter.
func EncodeFilter(f Filter) ([]byte, error) {
	if f == nil {
		f = Filter{}
	}
	return json.Marshal(f)
}

// DecodeFilter reads a stored filter.
func DecodeFilter(b []byte) (Filter, error) {
	out := Filter{}
	if len(b) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Uses reports whether f tests attr.
func (f Filter) Uses(attr string) bool {
	return slices.ContainsFunc(f, func(c Condition) bool { return c.Attr == attr })
}

// Match reports whether a meets every condition of f; an empty filter
// always matches.
func (f Filter) Match(a Attrs) bool {
	for _, c := range f {
		if !c.Match(a[c.Attr]) {
			return false
		}
	}
	return true
}

var regexps sync.Map // pattern → *regexp.Regexp

func compiled(p string) *regexp.Regexp {
	if r, ok := regexps.Load(p); ok {
		return r.(*regexp.Regexp)
	}
	r, err := regexp.Compile(p)
	if err != nil {
		return nil
	}
	regexps.Store(p, r)
	return r
}

// Match reports whether the values of the attribute meet c.
func (c Condition) Match(have []string) bool {
	if c.Op == OpNotEquals {
		return !slices.ContainsFunc(have, func(h string) bool {
			return slices.ContainsFunc(c.Values, func(v string) bool { return strings.EqualFold(h, v) })
		})
	}
	for _, h := range have {
		for _, v := range c.Values {
			if c.test(h, v) {
				return true
			}
		}
	}
	return false
}

func (c Condition) test(h, v string) bool {
	switch c.Op {
	case OpEquals:
		return strings.EqualFold(h, v)
	case OpContains:
		return strings.Contains(strings.ToLower(h), strings.ToLower(v))
	case OpStartsWith:
		return strings.HasPrefix(strings.ToLower(h), strings.ToLower(v))
	case OpEndsWith:
		return strings.HasSuffix(strings.ToLower(h), strings.ToLower(v))
	case OpRegex:
		r := compiled(v)
		return r != nil && r.MatchString(h)
	case OpInNetwork:
		ip, err := netip.ParseAddr(h)
		if err != nil {
			return false // a host name is in no network
		}
		n, ok := parseNetwork(v)
		return ok && n.contains(ip)
	}
	return false
}

// network is a CIDR network or an address range.
type network struct {
	prefix netip.Prefix
	rng    Range
}

func parseNetwork(s string) (network, bool) {
	if strings.Contains(s, "-") {
		r, err := ParseRange(s)
		return network{rng: r}, err == nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return network{prefix: canonPrefix(p)}, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.WithZone("").Unmap()
		return network{prefix: netip.PrefixFrom(a, a.BitLen())}, true
	}
	return network{}, false
}

func (n network) contains(ip netip.Addr) bool {
	if n.prefix.IsValid() {
		return containsAddr(n.prefix, ip)
	}
	return n.rng.Contains(ip)
}

// Range is an inclusive range of addresses of one family, written
// "a.b.c.d-e.f.g.h" (ADR-0160).
type Range struct {
	From, To netip.Addr
}

// ErrRange refuses a range that is not well formed.
var ErrRange = errors.New("invalid address range")

// ParseRange parses "from-to": two addresses of the same family, from not
// after to.
func ParseRange(s string) (Range, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	if !ok {
		return Range{}, ErrRange
	}
	from, err1 := netip.ParseAddr(strings.TrimSpace(a))
	to, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || from.Zone() != "" || to.Zone() != "" {
		return Range{}, ErrRange
	}
	from, to = from.Unmap(), to.Unmap()
	if from.Is4() != to.Is4() || to.Less(from) {
		return Range{}, ErrRange
	}
	return Range{From: from, To: to}, nil
}

func (r Range) String() string { return r.From.String() + "-" + r.To.String() }

// Contains reports whether ip is in r, in either notation of an IPv4
// address.
func (r Range) Contains(ip netip.Addr) bool {
	if !r.From.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is4() != r.From.Is4() {
		return false
	}
	return !ip.Less(r.From) && !r.To.Less(ip)
}

// NormalizeRanges checks ranges and returns them in canonical form,
// sorted and without duplicates.
func NormalizeRanges(in []string) ([]Range, error) {
	out := []Range{}
	for _, s := range in {
		r, err := ParseRange(s)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Range) int {
		if c := a.From.Compare(b.From); c != 0 {
			return c
		}
		return a.To.Compare(b.To)
	})
	return out, nil
}

// RangeStrings is the stored form of ranges.
func RangeStrings(rs []Range) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.String())
	}
	return out
}

// ParseRanges reads stored ranges.
func ParseRanges(ss []string) ([]Range, error) {
	out := make([]Range, 0, len(ss))
	for _, s := range ss {
		r, err := ParseRange(s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// InRanges reports whether ip is in one of rs.
func InRanges(rs []Range, ip netip.Addr) bool {
	return slices.ContainsFunc(rs, func(r Range) bool { return r.Contains(ip) })
}

// FromAddress reports whether ip is in one of nets or rs; with neither,
// every address is.
func FromAddress(nets []netip.Prefix, rs []Range, ip netip.Addr) bool {
	if len(nets) == 0 && len(rs) == 0 {
		return true
	}
	return InNetworks(nets, ip) || InRanges(rs, ip)
}

// NormalizeAccountNames checks the usernames of accounts a rule names:
// at most 50, distinct, each 1 to 128 characters without spaces or
// control characters (as accounts.username).
func NormalizeAccountNames(in []string) ([]string, error) {
	out := []string{}
	if len(in) > 50 {
		return nil, ErrFilter
	}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || len([]rune(s)) > 128 || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
			return nil, ErrFilter
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
}

// HasAccountName reports whether name is one of names, regardless of
// case.
func HasAccountName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) })
}
