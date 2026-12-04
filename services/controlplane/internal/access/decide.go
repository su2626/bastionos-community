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
	var protocolEnabled bool
	if err := tx.QueryRow(ctx, `SELECT ac.status, a.status, a.id, a.node_id,
			EXISTS (SELECT 1 FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $3)
		FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2`, org, req.Account, req.Protocol).
		Scan(&accountStatus, &assetStatus, &f.Asset, &node, &protocolEnabled); err != nil {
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
	}
	if d.Reason != "" {
		d.Policies, d.Actions = []uuid.UUID{}, []string{}
		return nil
	}

	f.Nodes = map[uuid.UUID]bool{}
	if node != nil {
		// Every ancestor, however deep: a missing one would drop its
		// denies. UNION (not UNION ALL) discards rows already seen, so
		// the walk ends even on a cycle.
		rows, err := tx.Query(ctx, `WITH RECURSIVE up(id, parent_id) AS (
				SELECT id, parent_id FROM nodes WHERE org_id = $1 AND id = $2
				UNION
				SELECT n.id, n.parent_id FROM nodes n JOIN up ON n.org_id = $1 AND n.id = up.parent_id
			) SELECT id FROM up`, org, *node)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range ids {
			f.Nodes[id] = true
		}
	}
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
		  AND EXISTS (SELECT 1 FROM access_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		      AND (s.user_id = $2 OR s.group_id = ANY($3)))
		  AND EXISTS (SELECT 1 FROM access_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id
		      AND (t.account_id = $4 OR t.asset_id = $5 OR t.node_id = ANY($6)))
		ORDER BY p.id`, org, req.User, groups, req.Account, f.Asset, nodes)
	if err != nil {
		return err
	}
	policies, err := pgx.CollectRows(rows, scanPolicy)
	if err != nil {
		return err
	}
	*d = Evaluate(policies, req, f)
	return nil
}
