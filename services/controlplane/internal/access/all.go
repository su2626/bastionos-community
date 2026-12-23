// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxAccessRows is the most account-and-protocol pairs All evaluates;
// beyond, the list is cut and says so.
const MaxAccessRows = 20000

// AccessProtocol is one protocol of an asset with the accounts the user may
// open by it.
type AccessProtocol struct {
	Protocol string
	Port     int
	Accounts []TargetAccount // by username
}

// AccessAsset is an asset the user may open by at least one protocol.
type AccessAsset struct {
	ID       uuid.UUID
	Name     string
	Address  string
	Platform string
	Node     uuid.UUID // uuid.Nil when the asset is in no node
	Tags     []string
	// Access holds the protocols the user may open the asset by, by name:
	// at least one, each with at least one account.
	Access []AccessProtocol
}

// AccessFilter narrows All: Q matches the name, the address or a tag,
// Platforms the asset's platform, Node the node and its sub-nodes.
type AccessFilter struct {
	Q         string
	Platforms []string
	Node      uuid.UUID
	// Protocols, when set, keeps only these protocols (through an access
	// relay, only the web terminal's).
	Protocols []string
	Offset    int
	Limit     int // 0: every asset
}

// Access is one page of everything a user may open in an organization.
type Access struct {
	Assets []AccessAsset // by name
	// Total counts the assets that match the filter, on every page.
	Total int
	// Platforms counts the assets of each platform that match the filter
	// except its platforms: what a filter by type would leave.
	Platforms map[string]int
	// Nodes are the nodes that hold an allowed asset and their ancestors,
	// whatever the filter: the tree of the user's access.
	Nodes []TargetNode
	// Truncated reports that the organization has more account and
	// protocol pairs than MaxAccessRows; only the first, by asset name,
	// were evaluated.
	Truncated bool
}

// All is TargetsFor for every protocol at once: each active asset the user
// may open now, from client, with the protocols and the accounts of each,
// as the gateways would decide (Evaluate with that protocol). It is a view
// for the console's workspace: a gateway decides again, and audits, at each
// connection. A user who is not an active member, or an organization that
// is not active, gets an empty list.
func (s *Store) All(ctx context.Context, org, user uuid.UUID, client netip.Addr, at time.Time, f AccessFilter) (Access, error) {
	out := Access{Assets: []AccessAsset{}, Nodes: []TargetNode{}, Platforms: map[string]int{}}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		policies, groups, ok, err := userPolicies(ctx, tx, org, user)
		if err != nil || !ok {
			return err
		}
		nodes, err := orgNodes(ctx, tx, org)
		if err != nil {
			return err
		}
		uf, err := loadFacts(ctx, tx, org, user, policies)
		if err != nil {
			return err
		}
		ancestors := func(id uuid.UUID) map[uuid.UUID]bool {
			seen := map[uuid.UUID]bool{}
			for id != uuid.Nil && !seen[id] {
				seen[id] = true
				id = nodes[id].Parent
			}
			return seen
		}

		rows, err := tx.Query(ctx, `SELECT ac.id, ac.username, ac.credential_type, ac.privileged, p.protocol, p.port,
				a.id, a.name, a.address, a.platform, coalesce(a.node_id, '00000000-0000-0000-0000-000000000000'), a.tags
			FROM accounts ac
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id
			WHERE ac.org_id = $1 AND ac.status = 'active' AND a.status = 'active' AND NOT ac.service_account
			ORDER BY lower(a.name), a.id, p.protocol, ac.username
			LIMIT $2`, org, MaxAccessRows+1)
		if err != nil {
			return err
		}
		type row struct {
			account  TargetAccount
			protocol string
			port     int
			asset    AccessAsset
		}
		var r row
		var all []row
		if _, err := pgx.ForEachRow(rows, []any{&r.account.ID, &r.account.Username, &r.account.CredentialType, &r.account.Privileged,
			&r.protocol, &r.port, &r.asset.ID, &r.asset.Name, &r.asset.Address, &r.asset.Platform, &r.asset.Node, &r.asset.Tags}, func() error {
			all = append(all, r)
			return nil
		}); err != nil {
			return err
		}
		if len(all) > MaxAccessRows {
			all, out.Truncated = all[:MaxAccessRows], true
		}

		var allowed []AccessAsset
		used := map[uuid.UUID]bool{}
		for _, r := range all {
			if len(f.Protocols) > 0 && !slices.Contains(f.Protocols, r.protocol) {
				continue
			}
			f := uf.facts(r.asset.ID, ancestors(r.asset.Node), groups, nodes, r.account.Username, r.asset.Name, r.asset.Address, r.asset.Platform, r.asset.Tags)
			d := Evaluate(policies, Request{User: user, Account: r.account.ID, Protocol: r.protocol, SourceIP: client, At: at}, f)
			if !d.Allowed {
				continue
			}
			c := r.account
			c.Actions, c.Ends, c.Policies = d.Actions, d.Ends, d.Policies
			last := len(allowed) - 1
			if last < 0 || allowed[last].ID != r.asset.ID {
				a := r.asset
				a.Access = nil
				allowed = append(allowed, a)
				last++
				for id := range f.Nodes {
					used[id] = true
				}
			}
			a := &allowed[last]
			if n := len(a.Access) - 1; n >= 0 && a.Access[n].Protocol == r.protocol {
				a.Access[n].Accounts = append(a.Access[n].Accounts, c)
			} else {
				a.Access = append(a.Access, AccessProtocol{Protocol: r.protocol, Port: r.port, Accounts: []TargetAccount{c}})
			}
		}
		for id := range used {
			out.Nodes = append(out.Nodes, nodes[id])
		}
		slices.SortFunc(out.Nodes, func(a, b TargetNode) int { return slices.Compare(a.ID[:], b.ID[:]) })

		needle := strings.ToLower(strings.TrimSpace(f.Q))
		matches := func(a AccessAsset) bool {
			if f.Node != uuid.Nil && !ancestors(a.Node)[f.Node] {
				return false
			}
			if needle == "" {
				return true
			}
			if strings.Contains(strings.ToLower(a.Name), needle) || strings.Contains(strings.ToLower(a.Address), needle) {
				return true
			}
			return slices.ContainsFunc(a.Tags, func(t string) bool { return strings.Contains(strings.ToLower(t), needle) })
		}
		var kept []AccessAsset
		for _, a := range allowed {
			if !matches(a) {
				continue
			}
			out.Platforms[a.Platform]++
			if len(f.Platforms) == 0 || slices.Contains(f.Platforms, a.Platform) {
				kept = append(kept, a)
			}
		}
		out.Total = len(kept)
		start := min(max(f.Offset, 0), len(kept))
		end := len(kept)
		if f.Limit > 0 {
			end = min(start+f.Limit, len(kept))
		}
		out.Assets = append(out.Assets, kept[start:end]...)
		return nil
	})
	return out, err
}

// userPolicies loads the active policies that name user, directly or by a
// group, and the user's groups. ok is false when the user is not an active
// member of an active organization, or when no policy allows anything.
func userPolicies(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) ([]Policy, map[uuid.UUID]bool, bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT o.status = 'active' AND u.status = 'active'
		FROM organizations o, org_members m JOIN users u ON u.id = m.user_id
		WHERE o.id = $1 AND m.org_id = $1 AND m.user_id = $2`, org, user).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !active) {
		return nil, nil, false, nil
	} else if err != nil {
		return nil, nil, false, err
	}
	groups := map[uuid.UUID]bool{}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.id, g.status = 'active' FROM group_members m
		JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id
		WHERE m.org_id = $1 AND m.user_id = $2`, org, user)
	if err != nil {
		return nil, nil, false, err
	}
	var gid uuid.UUID
	var gActive bool
	if _, err := pgx.ForEachRow(rows, []any{&gid, &gActive}, func() error { groups[gid] = gActive; return nil }); err != nil {
		return nil, nil, false, err
	}
	ids := make([]uuid.UUID, 0, len(groups))
	for g := range groups {
		ids = append(ids, g)
	}
	rows, err = tx.Query(ctx, "SELECT "+policyColumns+` FROM access_policies p
		WHERE p.org_id = $1 AND p.status = 'active'
		  AND (p.all_users OR p.user_filter <> '[]'
		       OR EXISTS (SELECT 1 FROM access_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		           AND (s.user_id = $2 OR s.group_id = ANY($3))))
		ORDER BY p.id`, org, user, ids)
	if err != nil {
		return nil, nil, false, err
	}
	policies, err := pgx.CollectRows(rows, scanPolicy)
	if err != nil {
		return nil, nil, false, err
	}
	if !slices.ContainsFunc(policies, func(p Policy) bool { return p.Effect == EffectAllow }) {
		return nil, nil, false, nil
	}
	return policies, groups, true, nil
}

// orgNodes loads the organization's nodes by id.
func orgNodes(ctx context.Context, tx pgx.Tx, org uuid.UUID) (map[uuid.UUID]TargetNode, error) {
	rows, err := tx.Query(ctx, "SELECT id, coalesce(parent_id, '00000000-0000-0000-0000-000000000000'), name FROM nodes WHERE org_id = $1", org)
	if err != nil {
		return nil, err
	}
	nodes := map[uuid.UUID]TargetNode{}
	var n TargetNode
	if _, err := pgx.ForEachRow(rows, []any{&n.ID, &n.Parent, &n.Name}, func() error { nodes[n.ID] = n; return nil }); err != nil {
		return nil, err
	}
	return nodes, nil
}

// userFacts are the attributes of one user, loaded once for the many
// accounts a list evaluates, and whether the policies need those of the
// targets (ADR-0160).
type userFacts struct {
	user, userAll Attrs
	targets       bool
}

// loadFacts loads what the policies test of user.
func loadFacts(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, policies []Policy) (userFacts, error) {
	users, targets := needsAttrs(policies)
	uf := userFacts{targets: targets}
	if users {
		var err error
		if uf.user, uf.userAll, err = userAttrsTx(ctx, tx, org, user); err != nil {
			return userFacts{}, err
		}
	}
	return uf, nil
}

// facts builds the Facts of one account.
func (uf userFacts) facts(asset uuid.UUID, ancestors map[uuid.UUID]bool, groups map[uuid.UUID]bool, nodes map[uuid.UUID]TargetNode,
	account, name, address, platform string, tags []string) Facts {
	f := Facts{Asset: asset, Nodes: ancestors, Groups: groups, User: uf.user, UserAll: uf.userAll}
	if uf.targets {
		names := make([]string, 0, len(ancestors))
		for id := range ancestors {
			names = append(names, nodes[id].Name)
		}
		slices.Sort(names)
		f.Target = TargetAttrs(account, name, address, platform, tags, names)
	}
	return f
}
