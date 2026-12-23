// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaxTargetAccounts is the most accounts Targets evaluates; beyond, the list is
// cut and says so.
const MaxTargetAccounts = 2000

// TargetAccount is an account the user may open, with what is granted.
type TargetAccount struct {
	ID             uuid.UUID
	Username       string
	CredentialType string
	Privileged     bool
	// Actions are the actions granted now, from the user's address: at
	// least one.
	Actions []string
	// Ends is when the access ends, nil when it does not (Decision.Ends).
	Ends *time.Time
	// Policies are the rules behind the access (Decision.Policies): the
	// allows that matched and the denies that took actions away.
	Policies []uuid.UUID
}

// TargetAsset is an asset with the accounts the user may open on it.
type TargetAsset struct {
	ID       uuid.UUID
	Name     string
	Address  string
	Platform string
	// Description is what the administrators wrote about the asset.
	Description string
	Node        uuid.UUID // uuid.Nil when the asset is in no node
	Port        int       // of the protocol asked for
	Tags        []string
	// Protocols are all the protocols the asset offers, whatever the
	// user may open: an asset missing from the SSH targets may offer SSH.
	Protocols []string
	Accounts  []TargetAccount
}

// TargetNode is a node above an allowed asset, for its path in a tree.
type TargetNode struct {
	ID     uuid.UUID
	Parent uuid.UUID // uuid.Nil at the top
	Name   string
}

// Targets is what a user may connect to in an organization.
type Targets struct {
	Assets []TargetAsset // by name, accounts by username
	// Nodes are the nodes that hold an allowed asset and their ancestors,
	// nothing more: a user does not learn the rest of the tree.
	Nodes []TargetNode
	// Truncated reports that the organization has more SSH accounts than
	// MaxTargetAccounts; only the first, by asset name, were evaluated.
	Truncated bool
}

// Folders are the paths of the nodes, their names joined by "/", which a
// name never holds.
func (t Targets) Folders() map[uuid.UUID]string {
	nodes := make(map[uuid.UUID]TargetNode, len(t.Nodes))
	for _, n := range t.Nodes {
		nodes[n.ID] = n
	}
	out := make(map[uuid.UUID]string, len(nodes))
	for id := range nodes {
		var names []string
		for at := id; at != uuid.Nil && len(names) < len(nodes); at = nodes[at].Parent {
			names = append(names, nodes[at].Name)
		}
		slices.Reverse(names)
		out[id] = strings.Join(names, "/")
	}
	return out
}

// Targets lists the active SSH accounts user may open in org now, from
// client, as the gateway would decide (Evaluate with the "ssh" protocol).
// It is a view for the console: the gateway decides again, and audits, at
// each connection. A user who is not an active member, or an organization
// that is not active, gets an empty list.
func (s *Store) Targets(ctx context.Context, org, user uuid.UUID, client netip.Addr, at time.Time) (Targets, error) {
	return s.TargetsFor(ctx, org, user, client, at, "ssh")
}

// TargetsFor is Targets for the accounts of assets that offer protocol,
// such as "postgresql" (ADR-0032), "mysql" (ADR-0033), "redis"
// (ADR-0060), "mongodb" (ADR-0064), "sqlserver" (ADR-0065), "oracle"
// (ADR-0088), "rdp" or "vnc" (ADR-0067).
func (s *Store) TargetsFor(ctx context.Context, org, user uuid.UUID, client netip.Addr, at time.Time, protocol string) (Targets, error) {
	out := Targets{Assets: []TargetAsset{}, Nodes: []TargetNode{}}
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

		rows, err := tx.Query(ctx, `SELECT ac.id, ac.username, ac.credential_type, ac.privileged,
				a.id, a.name, a.address, a.platform, a.description, coalesce(a.node_id, '00000000-0000-0000-0000-000000000000'), p.port, a.tags,
				array(SELECT o.protocol FROM asset_protocols o WHERE o.org_id = a.org_id AND o.asset_id = a.id ORDER BY o.protocol)
			FROM accounts ac
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $3
			WHERE ac.org_id = $1 AND ac.status = 'active' AND a.status = 'active' AND NOT ac.service_account
			ORDER BY lower(a.name), a.id, ac.username
			LIMIT $2`, org, MaxTargetAccounts+1, protocol)
		if err != nil {
			return err
		}
		type row struct {
			account TargetAccount
			asset   TargetAsset
		}
		var r row
		var all []row
		if _, err := pgx.ForEachRow(rows, []any{&r.account.ID, &r.account.Username, &r.account.CredentialType, &r.account.Privileged,
			&r.asset.ID, &r.asset.Name, &r.asset.Address, &r.asset.Platform, &r.asset.Description, &r.asset.Node, &r.asset.Port, &r.asset.Tags, &r.asset.Protocols}, func() error {
			all = append(all, r)
			return nil
		}); err != nil {
			return err
		}
		if len(all) > MaxTargetAccounts {
			all, out.Truncated = all[:MaxTargetAccounts], true
		}

		used := map[uuid.UUID]bool{}
		for _, r := range all {
			f := uf.facts(r.asset.ID, ancestors(r.asset.Node), groups, nodes, r.account.Username, r.asset.Name, r.asset.Address, r.asset.Platform, r.asset.Tags)
			d := Evaluate(policies, Request{User: user, Account: r.account.ID, Protocol: protocol, SourceIP: client, At: at}, f)
			if !d.Allowed {
				continue
			}
			r.account.Actions, r.account.Ends, r.account.Policies = d.Actions, d.Ends, d.Policies
			if last := len(out.Assets) - 1; last >= 0 && out.Assets[last].ID == r.asset.ID {
				out.Assets[last].Accounts = append(out.Assets[last].Accounts, r.account)
				continue
			}
			a := r.asset
			a.Accounts = []TargetAccount{r.account}
			out.Assets = append(out.Assets, a)
			for id := range f.Nodes {
				used[id] = true
			}
		}
		for id := range used {
			out.Nodes = append(out.Nodes, nodes[id])
		}
		slices.SortFunc(out.Nodes, func(a, b TargetNode) int { return slices.Compare(a.ID[:], b.ID[:]) })
		return nil
	})
	return out, err
}
