// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
)

// Request is a connection to evaluate.
type Request struct {
	User     uuid.UUID
	Account  uuid.UUID
	Protocol string
	// SourceIP is the client address; the zero value means unknown.
	SourceIP netip.Addr
	At       time.Time
	// Internal is a connection BastionOS makes for itself on a service
	// account (ADR-0153): a rotation through it, or of it. The policies
	// are not asked, as none may grant a service account; the state
	// checks are made. Set by the control plane, never from a request.
	// On any other account it changes nothing.
	Internal bool
}

// Facts are what the evaluator needs to know about the request, loaded by
// the caller (Store.Decide) from the inventory and the memberships.
type Facts struct {
	// Asset is the asset of the requested account.
	Asset uuid.UUID
	// Nodes holds the node of the asset and every ancestor of it.
	Nodes map[uuid.UUID]bool
	// Groups maps the groups the user belongs to, to whether each is
	// active. A disabled group still carries its denies, never its allows.
	Groups map[uuid.UUID]bool
	// User holds the attributes of the user for the user filters
	// (ADR-0160), the names of their active groups as AttrGroup; UserAll
	// is the same with every group, for the denies. Target holds those of
	// the account and its asset. Loaded only when a policy has a filter or
	// names accounts by username.
	User, UserAll, Target Attrs
}

// UserAttrs builds the attributes of a user.
func userAttrs(username, displayName, email string, groups []string) Attrs {
	a := Attrs{AttrUsername: {username}, AttrDisplayName: {displayName}, AttrGroup: groups}
	if email != "" {
		a[AttrEmail] = []string{email}
	}
	return a
}

// TargetAttrs builds the attributes of an account on an asset: nodes are
// the names of its node and of every parent.
func TargetAttrs(account, name, address, platform string, tags, nodes []string) Attrs {
	return Attrs{AttrAccount: {account}, AttrName: {name}, AttrAddress: {address}, AttrPlatform: {platform},
		AttrTag: tags, AttrNode: nodes}
}

// needsAttrs reports whether one of policies tests attributes of the user
// (users) or of the target (targets).
func needsAttrs(policies []Policy) (users, targets bool) {
	for i := range policies {
		users = users || len(policies[i].UserFilter) > 0
		targets = targets || len(policies[i].AssetFilter) > 0 || len(policies[i].AccountNames) > 0
	}
	return users, targets
}

// Reasons of a decision.
const (
	ReasonAllowed          = "allowed"
	ReasonDenied           = "denied_by_policy"
	ReasonNoMatch          = "no_matching_policy"
	ReasonNotMember        = "not_member"
	ReasonUserDisabled     = "user_disabled"
	ReasonOrgDisabled      = "organization_disabled"
	ReasonAccountDisabled  = "account_disabled"
	ReasonAssetDisabled    = "asset_disabled"
	ReasonProtocolDisabled = "protocol_not_enabled"
	// ReasonServiceAccount: the account is a service account (ADR-0153),
	// which no person connects to.
	ReasonServiceAccount = "service_account"
	// ReasonInternal: BastionOS's own connection on a service account
	// (ADR-0153), allowed by no policy.
	ReasonInternal = "internal"
)

// Decision is the result of an evaluation.
type Decision struct {
	Allowed bool
	Reason  string
	// Actions are the actions granted, sorted; empty when denied.
	Actions []string
	// Policies are, for a denied connection, the denies that matched; for
	// an allowed one, the allows that matched and the denies that took
	// actions away; in ID order.
	Policies []uuid.UUID
	// Until is when an allowed decision stops holding: the earliest end
	// (valid_until) of the allows that matched, nil when none has one. A
	// connection it authorizes must not outlive it.
	Until *time.Time
	// Ends is when the access itself ends, for the member to see
	// (ADR-0127): the latest end of the allows that still grant an
	// action, nil when one of them has no end. Until is when one
	// connection must stop; Ends is when nothing grants it any more.
	Ends *time.Time
	// Confirm, when not nil, is the confirmation a reviewer must give
	// before the connection opens (ADR-0138): asked by an allow that
	// grants an action.
	Confirm *Confirm
}

// Confirm is who must confirm a connection, and how long it waits: the
// reviewers of every allow that asks for one, the longest of their waits.
type Confirm struct {
	Policies      []uuid.UUID
	Users, Groups []uuid.UUID
	Minutes       int
}

// confirmOf merges the confirmations the allows that grant an action ask
// for; nil when none does.
func confirmOf(allows []*Policy, granted map[string]bool) *Confirm {
	var c *Confirm
	for _, p := range allows {
		if p.ConfirmMinutes == 0 || !slices.ContainsFunc(p.Actions, func(a string) bool { return granted[a] }) {
			continue
		}
		if c == nil {
			c = &Confirm{Policies: []uuid.UUID{}, Users: []uuid.UUID{}, Groups: []uuid.UUID{}}
		}
		c.Policies = append(c.Policies, p.ID)
		for _, u := range p.ConfirmUsers {
			if !slices.Contains(c.Users, u) {
				c.Users = append(c.Users, u)
			}
		}
		for _, g := range p.ConfirmGroups {
			if !slices.Contains(c.Groups, g) {
				c.Groups = append(c.Groups, g)
			}
		}
		c.Minutes = max(c.Minutes, p.ConfirmMinutes)
	}
	if c != nil {
		for _, l := range [][]uuid.UUID{c.Policies, c.Users, c.Groups} {
			slices.SortFunc(l, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
		}
	}
	return c
}

// Evaluate decides req against policies. It is deterministic and pure:
// the actions granted are those of the applicable allows minus those of
// the applicable denies, and none left means deny (a deny with every
// action always denies). Every condition narrows what a policy applies
// to. Where a condition cannot be evaluated (an unknown source address, an
// unknown time zone), an allow does not apply and a deny does: uncertainty
// never grants access.
//
// Priorities (ADR-0160): of the policies that apply, only those of the
// best (lowest) priority decide; the others are set aside. Policies that
// all have the default priority thus decide together, as before.
func Evaluate(policies []Policy, req Request, f Facts) Decision {
	var matched []*Policy
	best := MaxPriority + 1
	for i := range policies {
		p := &policies[i]
		deny := p.Effect == EffectDeny
		if p.Status != StatusActive || !p.covers(req, f, deny) || !p.holds(req, deny) {
			continue
		}
		matched = append(matched, p)
		best = min(best, p.priority())
	}
	var allows, denies []*Policy
	for _, p := range matched {
		if p.priority() != best {
			continue
		}
		if p.Effect == EffectDeny {
			denies = append(denies, p)
		} else {
			allows = append(allows, p)
		}
	}
	granted := map[string]bool{}
	for _, p := range allows {
		for _, a := range p.Actions {
			granted[a] = true
		}
	}
	// A deny that takes actions away shapes the decision; one whose
	// actions were not granted anyway does not, unless it denies.
	var shaping []*Policy
	for _, p := range denies {
		took := false
		for _, a := range p.Actions {
			if granted[a] {
				took = true
				delete(granted, a)
			}
		}
		if took {
			shaping = append(shaping, p)
		}
	}
	actions := make([]string, 0, len(granted))
	for _, a := range AllActions {
		if granted[a] {
			actions = append(actions, a)
		}
	}
	ids := func(ps ...[]*Policy) []uuid.UUID {
		out := []uuid.UUID{}
		for _, list := range ps {
			for _, p := range list {
				out = append(out, p.ID)
			}
		}
		slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
		return out
	}
	switch {
	case len(actions) > 0:
		var until *time.Time
		for _, p := range allows {
			if p.ValidUntil != nil && (until == nil || p.ValidUntil.Before(*until)) {
				until = p.ValidUntil
			}
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, Actions: actions, Policies: ids(allows, shaping), Until: until,
			Ends: ends(allows, granted), Confirm: confirmOf(allows, granted)}
	case len(denies) > 0:
		return Decision{Reason: ReasonDenied, Actions: []string{}, Policies: ids(denies)}
	}
	return Decision{Reason: ReasonNoMatch, Actions: []string{}, Policies: []uuid.UUID{}}
}

// priority is the policy's priority, DefaultPriority when unset (a
// policy built in code).
func (p *Policy) priority() int {
	if p.Priority == 0 {
		return DefaultPriority
	}
	return p.Priority
}

// covers reports whether the policy names the user and the account.
func (p *Policy) covers(req Request, f Facts, deny bool) bool {
	subject := p.AllUsers || slices.Contains(p.Users, req.User)
	for _, g := range p.Groups {
		if active, member := f.Groups[g]; member && (active || deny) {
			subject = true
		}
	}
	if len(p.UserFilter) > 0 {
		attrs := f.User
		if deny {
			attrs = f.UserAll
		}
		subject = attrs != nil && p.UserFilter.Match(attrs)
	}
	if !subject {
		return false
	}
	target := p.AllAssets || slices.Contains(p.Accounts, req.Account) || slices.Contains(p.Assets, f.Asset)
	for _, n := range p.Nodes {
		if f.Nodes[n] {
			target = true
		}
	}
	if len(p.AssetFilter) > 0 {
		target = f.Target != nil && p.AssetFilter.Match(f.Target)
	}
	if target && len(p.AccountNames) > 0 {
		name := f.Target[AttrAccount]
		target = len(name) == 1 && HasAccountName(p.AccountNames, name[0])
	}
	return target && (len(p.Protocols) == 0 || slices.Contains(p.Protocols, req.Protocol))
}

// holds reports whether the conditions of the policy hold for req.
func (p *Policy) holds(req Request, deny bool) bool {
	if p.ValidFrom != nil && req.At.Before(*p.ValidFrom) {
		return false
	}
	if p.ValidUntil != nil && !req.At.Before(*p.ValidUntil) {
		return false
	}
	// A condition that cannot be evaluated counts as met for a deny and
	// unmet for an allow; the other conditions still apply.
	if len(p.SourceCIDRs)+len(p.SourceRanges) > 0 {
		if !req.SourceIP.IsValid() {
			if !deny {
				return false
			}
		} else if !FromAddress(p.SourceCIDRs, p.SourceRanges, req.SourceIP) {
			return false
		}
	}
	if len(p.Schedule) > 0 {
		loc, err := time.LoadLocation(p.TimeZone)
		if err != nil {
			return deny
		}
		t := req.At.In(loc)
		minute := t.Hour()*60 + t.Minute()
		if !slices.ContainsFunc(p.Schedule, func(w Window) bool {
			return slices.Contains(w.Days, t.Weekday()) && minute >= w.Start && minute < w.End
		}) {
			return false
		}
	}
	return true
}

// containsAddr reports whether network c contains ip, in either notation
// of an IPv4 address: a.b.c.d or ::ffff:a.b.c.d. A network written one way
// thus matches a client seen the other way. An IPv6 zone (fe80::1%eth0)
// names a local interface, not a network, and is ignored.
func containsAddr(c netip.Prefix, ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if c.Contains(ip) {
		return true
	}
	return ip.Is4() && c.Contains(netip.AddrFrom16(ip.As16()))
}

// canonPrefix masks p and writes an IPv4-mapped network (::ffff:a.b.c.d/n,
// n >= 96) as the IPv4 network it covers.
func canonPrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// ends is the latest end of the allows that grant one of the actions
// left, nil when one of them never ends.
func ends(allows []*Policy, granted map[string]bool) *time.Time {
	var out *time.Time
	for _, p := range allows {
		if !slices.ContainsFunc(p.Actions, func(a string) bool { return granted[a] }) {
			continue
		}
		if p.ValidUntil == nil {
			return nil
		}
		if out == nil || p.ValidUntil.After(*out) {
			out = p.ValidUntil
		}
	}
	return out
}

// Helpers shared with the sign-in rules (ADR-0137), which take the same
// networks and weekly schedules as access policies.

// InNetworks reports whether ip is in one of nets, in either notation of
// an IPv4 address.
func InNetworks(nets []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(nets, func(c netip.Prefix) bool { return containsAddr(c, ip) })
}

// InSchedule reports whether at falls in one of ws, read in the IANA zone
// tz; ok is false when the zone is unknown.
func InSchedule(ws []Window, tz string, at time.Time) (in, ok bool) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false, false
	}
	t := at.In(loc)
	minute := t.Hour()*60 + t.Minute()
	return slices.ContainsFunc(ws, func(w Window) bool {
		return slices.Contains(w.Days, t.Weekday()) && minute >= w.Start && minute < w.End
	}), true
}
