// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Notice before an access ends (ADR-0127). An active allow policy with an
// end (valid_until) is announced once, EndingNotice before it, by an
// audit event: export destinations and alerts carry it, and "My access"
// shows the end to the members it grants.

// PolicyEnding is audited when an access policy will end within
// EndingNotice.
const PolicyEnding = "bastionos.audit.access.policy_ending/v1"

const (
	// EndingNotice is how long before its end a policy is announced.
	EndingNotice = 7 * 24 * time.Hour
	// endingTick is how often the control plane looks for policies to
	// announce.
	endingTick = time.Hour
	// endingBatch bounds the policies announced per organization and pass.
	endingBatch = 500
	// maxNamed bounds the users and groups an event names.
	maxNamed = 100
)

// AnnounceEnding audits, in every organization, the active allow policies
// that end within EndingNotice of now and were not announced for that
// end. Policies of premium modules (managed_by) are left to them: their
// grants last hours. It returns how many it announced.
func (s *Store) AnnounceEnding(ctx context.Context, now time.Time) (int, error) {
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations WHERE status = 'active' ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, org := range orgs {
		err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
			type due struct {
				id    uuid.UUID
				name  string
				until time.Time
			}
			rows, err := tx.Query(ctx, `SELECT id, name, valid_until FROM access_policies
				WHERE org_id = $1 AND effect = 'allow' AND status = 'active' AND managed_by IS NULL
				  AND valid_until > $2 AND valid_until <= $3
				  AND ending_notice_for IS DISTINCT FROM valid_until
				ORDER BY valid_until, id LIMIT $4 FOR UPDATE SKIP LOCKED`, org, now, now.Add(EndingNotice), endingBatch)
			if err != nil {
				return err
			}
			list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
				var d due
				return d, r.Scan(&d.id, &d.name, &d.until)
			})
			if err != nil {
				return err
			}
			for _, d := range list {
				users, groups, err := policySubjects(ctx, tx, org, d.id)
				if err != nil {
					return err
				}
				if err := audit.Append(ctx, tx, audit.Event{
					Schema: PolicyEnding, Org: org, Outcome: audit.Success,
					Actor:  &audit.Actor{Type: audit.ActorSystem, Display: "access end notice"},
					Target: map[string]string{"access_policy_id": d.id.String()},
					Data: map[string]any{"name": d.name, "valid_until": d.until.UTC().Format(time.RFC3339),
						"users": users, "groups": groups},
				}); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE access_policies SET ending_notice_for = valid_until WHERE org_id = $1 AND id = $2",
					org, d.id); err != nil {
					return err
				}
				n++
			}
			return nil
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// policySubjects returns the IDs of the users and groups a policy names,
// at most maxNamed of each.
func policySubjects(ctx context.Context, tx pgx.Tx, org, policy uuid.UUID) (users, groups []string, err error) {
	users, groups = []string{}, []string{}
	rows, err := tx.Query(ctx, `SELECT user_id, group_id FROM access_policy_subjects
		WHERE org_id = $1 AND policy_id = $2 ORDER BY coalesce(user_id, group_id)`, org, policy)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u, g *uuid.UUID
		if err := rows.Scan(&u, &g); err != nil {
			return nil, nil, err
		}
		switch {
		case u != nil && len(users) < maxNamed:
			users = append(users, u.String())
		case g != nil && len(groups) < maxNamed:
			groups = append(groups, g.String())
		}
	}
	return users, groups, rows.Err()
}

// AnnounceEndingEvery runs AnnounceEnding at once and then every hour
// until ctx ends; log reports failures.
func (s *Store) AnnounceEndingEvery(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	t := time.NewTicker(endingTick)
	defer t.Stop()
	for {
		started := time.Now()
		n, err := s.AnnounceEnding(ctx, started)
		s.Tasks.Done(ctx, tasks.AccessEndNotice, started, n, err)
		if err != nil && ctx.Err() == nil {
			log(ctx, "announcing access policies that end failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
