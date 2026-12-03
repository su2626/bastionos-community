// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Group is a directory group as BastionOS knows it, with the BastionOS
// group it feeds.
type Group struct {
	ID        uuid.UUID
	DN        string
	Name      string
	GroupID   *uuid.UUID
	GroupName string
	Present   bool
	Members   int // directory members in the BastionOS group
}

// Page bounds a list. After is the last ID of the previous page.
type Page = iam.Page

// GroupFilter narrows a list of directory groups.
type GroupFilter struct {
	// Q matches the name or DN, ignoring case.
	Q string
	// Unmapped keeps the groups without a BastionOS group.
	Unmapped bool
}

func pageLimit(p Page) int {
	switch {
	case p.Limit <= 0:
		return 50
	case p.Limit > 500:
		return 500
	}
	return p.Limit
}

// ListGroups returns one page of the directory's groups, by name. An
// organization may have hundreds: the list is searched and paged on the
// server.
func (s *Store) ListGroups(ctx context.Context, org, dir uuid.UUID, f GroupFilter, p Page) ([]Group, string, error) {
	limit := pageLimit(p)
	q := strings.TrimSpace(f.Q)
	if len(q) > 200 {
		return nil, "", ErrInvalid
	}
	var out []Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := get(ctx, tx, org, dir, false); err != nil {
			return err
		}
		// Keyset paging on (lower(name), id), encoded in the cursor.
		afterName, afterID := "", uuid.Nil
		if p.After != uuid.Nil {
			if err := tx.QueryRow(ctx, "SELECT lower(name) FROM directory_groups WHERE org_id = $1 AND id = $2", org, p.After).Scan(&afterName); err != nil {
				return ErrInvalid
			}
			afterID = p.After
		}
		rows, err := tx.Query(ctx, `SELECT d.id, d.dn, d.name, d.group_id, coalesce(g.name, ''), d.present,
				(SELECT count(*) FROM group_members m WHERE m.org_id = d.org_id AND m.group_id = d.group_id AND m.source = 'directory')
			FROM directory_groups d LEFT JOIN groups g ON g.org_id = d.org_id AND g.id = d.group_id
			WHERE d.org_id = $1 AND d.directory_id = $2
				AND ($3 = '' OR strpos(lower(d.name), lower($3)) > 0 OR strpos(lower(d.dn), lower($3)) > 0)
				AND (NOT $4 OR d.group_id IS NULL)
				AND ($5 = '00000000-0000-0000-0000-000000000000'::uuid OR (lower(d.name), d.id) > ($6, $5))
			ORDER BY lower(d.name), d.id LIMIT $7`,
			org, dir, q, f.Unmapped, afterID, afterName, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Group, error) {
			var g Group
			err := row.Scan(&g.ID, &g.DN, &g.Name, &g.GroupID, &g.GroupName, &g.Present, &g.Members)
			return g, err
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}

// MapGroup links a directory group to a BastionOS group of the
// organization, or unlinks it (group nil). Unlinking removes the
// directory memberships the link brought; the group itself stays. The
// next run brings the members of the new link.
func (s *Store) MapGroup(ctx context.Context, org, dir, id uuid.UUID, group *uuid.UUID) (Group, error) {
	var out Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		// A deleted directory's groups feed nothing any more.
		if _, err := get(ctx, tx, org, dir, true); err != nil {
			return err
		}
		var old *uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT group_id FROM directory_groups WHERE org_id = $1 AND directory_id = $2 AND id = $3 FOR UPDATE",
			org, dir, id).Scan(&old); err != nil {
			return err
		}
		if group != nil {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM groups WHERE org_id = $1 AND id = $2)", org, *group).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrInvalid
			}
		}
		if old != nil && (group == nil || *old != *group) {
			if _, err := tx.Exec(ctx, `DELETE FROM group_members m USING directory_users l
				WHERE m.org_id = $1 AND m.group_id = $2 AND m.source = 'directory'
					AND l.org_id = m.org_id AND l.user_id = m.user_id AND l.directory_id = $3`, org, *old, dir); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE directory_groups SET group_id = $4 WHERE org_id = $1 AND directory_id = $2 AND id = $3",
			org, dir, id, group); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT d.id, d.dn, d.name, d.group_id, coalesce(g.name, ''), d.present, 0
			FROM directory_groups d LEFT JOIN groups g ON g.org_id = d.org_id AND g.id = d.group_id
			WHERE d.org_id = $1 AND d.id = $2`, org, id)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (Group, error) {
			var g Group
			err := row.Scan(&g.ID, &g.DN, &g.Name, &g.GroupID, &g.GroupName, &g.Present, &g.Members)
			return g, err
		}); err != nil {
			return err
		}
		extra := map[string]any{"directory_group_id": id.String()}
		if group != nil {
			extra["group_id"] = group.String()
		}
		return changed(ctx, tx, org, "directory", "map_group", dir, extra)
	})
	return out, err
}

// ListRuns returns one page of the directory's runs, newest first.
func (s *Store) ListRuns(ctx context.Context, org, dir uuid.UUID, p Page) ([]Run, string, error) {
	limit := pageLimit(p)
	var out []Run
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := get(ctx, tx, org, dir, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, directory_id, dry_run, trigger, status, started_at, finished_at, counts, conflicts, error
			FROM directory_syncs WHERE org_id = $1 AND directory_id = $2 AND ($3 = '00000000-0000-0000-0000-000000000000'::uuid OR id < $3)
			ORDER BY id DESC LIMIT $4`, org, dir, p.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Run, error) {
			var r Run
			var counts, conflicts []byte
			if err := row.Scan(&r.ID, &r.DirectoryID, &r.DryRun, &r.Trigger, &r.Status, &r.StartedAt, &r.FinishedAt,
				&counts, &conflicts, &r.Error); err != nil {
				return r, err
			}
			if err := json.Unmarshal(counts, &r.Counts); err != nil {
				return r, err
			}
			return r, json.Unmarshal(conflicts, &r.Conflicts)
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}
