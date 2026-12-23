// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Decide evaluates req in org: first the state of the organization, the
// user, the account and its asset (anything disabled denies), then the
// policies that name the user and the account. An account of another
// organization is ErrNotFound.
func (s *Store) Decide(ctx context.Context, org uuid.UUID, req Request) (Decision, error) {
	var d Decision
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		d, err = DecideTx(ctx, tx, org, req)
		return err
	})
	if errors.Is(err, iam.ErrNotFound) {
		return Decision{}, iam.ErrNotFound
	}
	return d, err
}

// HoldsTx reports whether the policies a connection was authorized with
// (Decision.Policies) all still stand at now: each exists and is active,
// none has ended, and at least one still allows. A deleted grant, a
// deleted or disabled policy and an allow turned into a deny all end the
// access they gave, and with it the connections it authorized.
func HoldsTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, policies []uuid.UUID, now time.Time) (bool, error) {
	var standing, allows int
	err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE effect = 'allow') FROM access_policies
		WHERE org_id = $1 AND id = ANY($2) AND status = 'active' AND (valid_until IS NULL OR valid_until > $3)`,
		org, policies, now).Scan(&standing, &allows)
	return standing == len(policies) && allows > 0, err
}

// DecideTx is Decide in the caller's transaction on org. An account that
// is not there is pgx.ErrNoRows.
func DecideTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, req Request) (Decision, error) {
	var d Decision
	err := decide(ctx, tx, org, req, &d)
	return d, err
}

func decide(ctx context.Context, tx pgx.Tx, org uuid.UUID, req Request, d *Decision) error {
	var orgStatus string
	if err := tx.QueryRow(ctx, "SELECT status FROM organizations WHERE id = $1", org).Scan(&orgStatus); err != nil {
		return err
	}
	var f Facts
	var accountStatus, assetStatus string
	var node *uuid.UUID
	var protocolEnabled, service bool
	var username, assetName, address, platform string
	var tags []string
	if err := tx.QueryRow(ctx, `SELECT ac.status, a.status, a.id, a.node_id, ac.service_account,
			EXISTS (SELECT 1 FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $3),
			ac.username, a.name, a.address, a.platform, a.tags
		FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2`, org, req.Account, req.Protocol).
		Scan(&accountStatus, &assetStatus, &f.Asset, &node, &service, &protocolEnabled, &username, &assetName, &address, &platform, &tags); err != nil {
		return err
	}
	var userStatus string
	err := tx.QueryRow(ctx, `SELECT u.status FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND m.user_id = $2`, org, req.User).Scan(&userStatus)
	member := !errors.Is(err, pgx.ErrNoRows)
	switch {
	case err != nil && member:
		return err
	case orgStatus != StatusActive:
		*d = Decision{Reason: ReasonOrgDisabled}
	case !member:
		*d = Decision{Reason: ReasonNotMember}
	case userStatus != StatusActive:
		*d = Decision{Reason: ReasonUserDisabled}
	case assetStatus != StatusActive:
		*d = Decision{Reason: ReasonAssetDisabled}
	case accountStatus != StatusActive:
		*d = Decision{Reason: ReasonAccountDisabled}
	case !protocolEnabled:
		*d = Decision{Reason: ReasonProtocolDisabled}
	case service && !req.Internal:
		// No policy grants a service account (ADR-0153).
		*d = Decision{Reason: ReasonServiceAccount}
	case service:
		*d = Decision{Allowed: true, Reason: ReasonInternal, Actions: []string{ActionConnect}, Policies: []uuid.UUID{}}
		return nil
	}
	if d.Reason != "" {
		d.Policies, d.Actions = []uuid.UUID{}, []string{}
		return nil
	}

	f.Nodes = map[uuid.UUID]bool{}
	nodeNames := []string{}
	if node != nil {
		// Every ancestor, however deep: a missing one would drop its
		// denies. UNION (not UNION ALL) discards rows already seen, so
		// the walk ends even on a cycle.
		rows, err := tx.Query(ctx, `WITH RECURSIVE up(id, parent_id, name) AS (
				SELECT id, parent_id, name FROM nodes WHERE org_id = $1 AND id = $2
				UNION
				SELECT n.id, n.parent_id, n.name FROM nodes n JOIN up ON n.org_id = $1 AND n.id = up.parent_id
			) SELECT id, name FROM up`, org, *node)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var name string
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
			f.Nodes[id] = true
			nodeNames = append(nodeNames, name)
			return nil
		}); err != nil {
			return err
		}
	}
	f.Target = TargetAttrs(username, assetName, address, platform, tags, nodeNames)
	f.Groups = map[uuid.UUID]bool{}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.id, g.status = 'active' FROM group_members m
		JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id
		WHERE m.org_id = $1 AND m.user_id = $2`, org, req.User)
	if err != nil {
		return err
	}
	var gid uuid.UUID
	var active bool
	if _, err := pgx.ForEachRow(rows, []any{&gid, &active}, func() error { f.Groups[gid] = active; return nil }); err != nil {
		return err
	}

	// The candidate policies: those naming the user (directly or
	// through a group) and the account, its asset or one of its
	// nodes. Evaluate checks all of it again, with the conditions.
	groups := make([]uuid.UUID, 0, len(f.Groups))
	for g := range f.Groups {
		groups = append(groups, g)
	}
	nodes := make([]uuid.UUID, 0, len(f.Nodes))
	for n := range f.Nodes {
		nodes = append(nodes, n)
	}
	rows, err = tx.Query(ctx, "SELECT "+policyColumns+` FROM access_policies p
		WHERE p.org_id = $1 AND p.status = 'active'
		  AND (p.all_users OR p.user_filter <> '[]'
		       OR EXISTS (SELECT 1 FROM access_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		           AND (s.user_id = $2 OR s.group_id = ANY($3))))
		  AND (p.all_assets OR p.asset_filter <> '[]'
		       OR EXISTS (SELECT 1 FROM access_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id
		           AND (t.account_id = $4 OR t.asset_id = $5 OR t.node_id = ANY($6))))
		ORDER BY p.id`, org, req.User, groups, req.Account, f.Asset, nodes)
	if err != nil {
		return err
	}
	policies, err := pgx.CollectRows(rows, scanPolicy)
	if err != nil {
		return err
	}
	if users, _ := needsAttrs(policies); users {
		if f.User, f.UserAll, err = userAttrsTx(ctx, tx, org, req.User); err != nil {
			return err
		}
	}
	*d = Evaluate(policies, req, f)
	return nil
}

// UserAttrsTx is userAttrsTx, for the rules of other packages (masking,
// clipboard).
func UserAttrsTx(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) (active, all Attrs, err error) {
	return userAttrsTx(ctx, tx, org, user)
}

// TargetAttrsTx loads the attributes of account in org, its asset's and
// its nodes' (ADR-0160).
func TargetAttrsTx(ctx context.Context, tx pgx.Tx, org, account uuid.UUID) (Attrs, error) {
	var username, name, address, platform string
	var tags []string
	var node *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT ac.username, a.name, a.address, a.platform, a.tags, a.node_id
		FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&username, &name, &address, &platform, &tags, &node); err != nil {
		return nil, err
	}
	nodes := []string{}
	if node != nil {
		rows, err := tx.Query(ctx, `WITH RECURSIVE up(id, parent_id, name) AS (
				SELECT id, parent_id, name FROM nodes WHERE org_id = $1 AND id = $2
				UNION
				SELECT n.id, n.parent_id, n.name FROM nodes n JOIN up ON n.org_id = $1 AND n.id = up.parent_id
			) SELECT name FROM up ORDER BY name`, org, *node)
		if err != nil {
			return nil, err
		}
		if nodes, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, err
		}
	}
	return TargetAttrs(username, name, address, platform, tags, nodes), nil
}

// userAttrsTx loads the attributes of user in org for the user filters
// (ADR-0160): active holds the names of their active groups, all those of
// every group.
func userAttrsTx(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) (active, all Attrs, err error) {
	var username, display, email string
	if err := tx.QueryRow(ctx, "SELECT username, display_name, coalesce(email, '') FROM users WHERE id = $1", user).
		Scan(&username, &display, &email); err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.name, g.status = 'active' FROM group_members m
		JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id
		WHERE m.org_id = $1 AND m.user_id = $2 ORDER BY 1`, org, user)
	if err != nil {
		return nil, nil, err
	}
	var name string
	var on bool
	var activeGroups, allGroups []string
	if _, err := pgx.ForEachRow(rows, []any{&name, &on}, func() error {
		allGroups = append(allGroups, name)
		if on {
			activeGroups = append(activeGroups, name)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	return userAttrs(username, display, email, activeGroups), userAttrs(username, display, email, allGroups), nil
}
