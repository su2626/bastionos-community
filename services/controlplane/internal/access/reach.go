// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Reach is what a member may open on an account by a protocol at some
// time, from some address: the view of a compliance report (ADR-0124),
// never a decision. A gateway decides with Evaluate at each connection.
type Reach struct {
	Allowed bool
	// Actions granted, sorted.
	Actions []string
	// Policies are the allows that grant them, in ID order.
	Policies []uuid.UUID
	// Conditional reports that the access depends on a source address or
	// a schedule: an allow that grants it has such a condition, or a deny
	// with one may take it away at times.
	Conditional bool
}

// Reachable tells what req.User may open on req.Account by req.Protocol
// at req.At, whatever the source address and the hour: an allow with a
// source or schedule condition counts, and marks the access conditional;
// a deny takes actions away only when it has no such condition (one that
// has marks the access conditional). Validity dates hold as in Evaluate.
// It over-reports on purpose: a report lists what could be opened.
//
// With priorities (ADR-0160), the best priority that applies decides; when
// one of its policies has a condition, the next priorities may decide at
// other times and count too, the access then being conditional.
func Reachable(policies []Policy, req Request, f Facts) Reach {
	var matched []*Policy
	for i := range policies {
		p := &policies[i]
		if p.Status == StatusActive && p.covers(req, f, p.Effect == EffectDeny) && p.inDates(req) {
			matched = append(matched, p)
		}
	}
	slices.SortStableFunc(matched, func(a, b *Policy) int { return a.priority() - b.priority() })
	out := Reach{Actions: []string{}, Policies: []uuid.UUID{}}
	for start := 0; start < len(matched); {
		end := start
		for end < len(matched) && matched[end].priority() == matched[start].priority() {
			end++
		}
		group := matched[start:end]
		r := reachable(group)
		out.Allowed = out.Allowed || r.Allowed
		out.Actions = union(out.Actions, r.Actions)
		out.Policies = union(out.Policies, r.Policies)
		out.Conditional = out.Conditional || r.Conditional
		if !slices.ContainsFunc(group, func(p *Policy) bool { return p.conditioned() }) {
			break // this priority always decides
		}
		if end < len(matched) && (r.Allowed || slices.ContainsFunc(matched[end:], func(p *Policy) bool { return p.Effect == EffectAllow })) {
			out.Conditional = true
		}
		start = end
	}
	sortedActions := []string{}
	for _, a := range AllActions {
		if slices.Contains(out.Actions, a) {
			sortedActions = append(sortedActions, a)
		}
	}
	out.Actions = sortedActions
	slices.SortFunc(out.Policies, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return out
}

// reachable is Reachable within one priority.
func reachable(matched []*Policy) Reach {
	var allows []*Policy
	var denies []*Policy
	conditional := false
	for _, p := range matched {
		deny := p.Effect == EffectDeny
		if deny {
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
	for _, p := range denies {
		if p.conditioned() {
			for _, a := range p.Actions {
				if granted[a] {
					conditional = true
				}
			}
			continue
		}
		for _, a := range p.Actions {
			delete(granted, a)
		}
	}
	out := Reach{Actions: []string{}, Policies: []uuid.UUID{}}
	for _, a := range AllActions {
		if granted[a] {
			out.Actions = append(out.Actions, a)
		}
	}
	if len(out.Actions) == 0 {
		return out
	}
	out.Allowed = true
	for _, p := range allows {
		// Only the allows that still grant something count.
		if slices.ContainsFunc(p.Actions, func(a string) bool { return granted[a] }) {
			out.Policies = append(out.Policies, p.ID)
			if p.conditioned() {
				conditional = true
			}
		}
	}
	slices.SortFunc(out.Policies, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	out.Conditional = conditional
	return out
}

// inDates reports whether req.At is within the policy's validity dates.
func (p *Policy) inDates(req Request) bool {
	if p.ValidFrom != nil && req.At.Before(*p.ValidFrom) {
		return false
	}
	return p.ValidUntil == nil || req.At.Before(*p.ValidUntil)
}

// conditioned reports whether the policy depends on the source address
// or the hour.
func (p *Policy) conditioned() bool {
	return len(p.SourceCIDRs) > 0 || len(p.SourceRanges) > 0 || len(p.Schedule) > 0
}

// ReachAccount is an account a member may open, as a report lists it.
type ReachAccount struct {
	Account    uuid.UUID
	Username   string
	Privileged bool
	Asset      uuid.UUID
	AssetName  string
	Address    string
	Platform   string
	// Protocols by name, Actions sorted, Policies in ID order: over every
	// protocol of the account.
	Protocols   []string
	Actions     []string
	Policies    []uuid.UUID
	Conditional bool
}

// Reach lists, for each of users, the active accounts of active assets
// they may open at some hour from some address (Reachable), by asset
// name then account. A user who is not an active member, or whom no
// policy allows anything, gets none. truncated reports that the
// organization has more account and protocol pairs than MaxAccessRows:
// only the first were looked at.
func (s *Store) Reach(ctx context.Context, org uuid.UUID, users []uuid.UUID, at time.Time) (map[uuid.UUID][]ReachAccount, bool, error) {
	out := map[uuid.UUID][]ReachAccount{}
	truncated := false
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		nodes, err := orgNodes(ctx, tx, org)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT ac.id, ac.username, ac.privileged, p.protocol,
				a.id, a.name, a.address, a.platform, coalesce(a.node_id, '00000000-0000-0000-0000-000000000000'), a.tags
			FROM accounts ac
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id
			WHERE ac.org_id = $1 AND ac.status = 'active' AND a.status = 'active' AND NOT ac.service_account
			ORDER BY lower(a.name), a.id, ac.username, ac.id, p.protocol
			LIMIT $2`, org, MaxAccessRows+1)
		if err != nil {
			return err
		}
		type row struct {
			acct     ReachAccount
			protocol string
			node     uuid.UUID
			tags     []string
		}
		var r row
		var all []row
		if _, err := pgx.ForEachRow(rows, []any{&r.acct.Account, &r.acct.Username, &r.acct.Privileged, &r.protocol,
			&r.acct.Asset, &r.acct.AssetName, &r.acct.Address, &r.acct.Platform, &r.node, &r.tags}, func() error {
			all = append(all, r)
			return nil
		}); err != nil {
			return err
		}
		if len(all) > MaxAccessRows {
			all, truncated = all[:MaxAccessRows], true
		}
		ancestors := map[uuid.UUID]map[uuid.UUID]bool{}
		chain := func(id uuid.UUID) map[uuid.UUID]bool {
			if m, ok := ancestors[id]; ok {
				return m
			}
			seen := map[uuid.UUID]bool{}
			for n := id; n != uuid.Nil && !seen[n]; n = nodes[n].Parent {
				seen[n] = true
			}
			ancestors[id] = seen
			return seen
		}
		for _, user := range users {
			policies, groups, ok, err := userPolicies(ctx, tx, org, user)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			uf, err := loadFacts(ctx, tx, org, user, policies)
			if err != nil {
				return err
			}
			var list []ReachAccount
			for _, r := range all {
				d := Reachable(policies, Request{User: user, Account: r.acct.Account, Protocol: r.protocol, At: at},
					uf.facts(r.acct.Asset, chain(r.node), groups, nodes, r.acct.Username, r.acct.AssetName, r.acct.Address, r.acct.Platform, r.tags))
				if !d.Allowed {
					continue
				}
				last := len(list) - 1
				if last < 0 || list[last].Account != r.acct.Account {
					a := r.acct
					a.Protocols, a.Actions, a.Policies = nil, nil, nil
					list = append(list, a)
					last++
				}
				a := &list[last]
				a.Protocols = append(a.Protocols, r.protocol)
				a.Actions = union(a.Actions, d.Actions)
				a.Policies = union(a.Policies, d.Policies)
				a.Conditional = a.Conditional || d.Conditional
			}
			for i := range list {
				slices.SortFunc(list[i].Policies, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
				sorted := []string{}
				for _, act := range AllActions {
					if slices.Contains(list[i].Actions, act) {
						sorted = append(sorted, act)
					}
				}
				list[i].Actions = sorted
			}
			if len(list) > 0 {
				out[user] = list
			}
		}
		return nil
	})
	return out, truncated, err
}

func union[T comparable](a, b []T) []T {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}
