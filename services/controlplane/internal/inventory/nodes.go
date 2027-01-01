// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Node is a folder of the asset tree of one organization. Access policies
// can target a node and everything below it (EP-AUTHZ-02).
type Node struct {
	ID        uuid.UUID
	OrgID     uuid.UUID
	ParentID  uuid.UUID // uuid.Nil at the top of the tree
	Name      string
	Assets    int // directly in the node, not below it; set by ListNodes only
	CreatedAt time.Time
	UpdatedAt time.Time
}

const nodeColumns = "id, org_id, coalesce(parent_id, '00000000-0000-0000-0000-000000000000'), name, created_at, updated_at"

func scanNode(row pgx.CollectableRow) (Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.OrgID, &n.ParentID, &n.Name, &n.CreatedAt, &n.UpdatedAt)
	return n, err
}

// validName accepts 1 to max characters without control characters or
// surrounding spaces; nodes also refuse "/", which separates path
// segments in the UI.
func validName(s string, max int, slash bool) bool {
	if s == "" || s != strings.TrimSpace(s) || len([]rune(s)) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || (!slash && r == '/') {
			return false
		}
	}
	return true
}

func nullID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// lockTree serializes, until tx ends, the changes to the node tree of org,
// so two concurrent moves cannot create a cycle together.
func lockTree(ctx context.Context, tx pgx.Tx, org uuid.UUID) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('bastionos:nodes:' || $1::text))", org)
	return err
}

// CreateNodeTx creates a node under parent (uuid.Nil for the top) in tx, a
// transaction scoped to org.
func CreateNodeTx(ctx context.Context, tx pgx.Tx, org, parent uuid.UUID, name string) (Node, error) {
	name = strings.TrimSpace(name)
	if !validName(name, 128, false) {
		return Node{}, iam.ErrInvalid
	}
	rows, err := tx.Query(ctx, `INSERT INTO nodes (id, org_id, parent_id, name)
		VALUES ($1, $2, $3, $4) RETURNING `+nodeColumns, newID(), org, nullID(parent), name)
	if err != nil {
		return Node{}, mapError(err)
	}
	n, err := pgx.CollectExactlyOneRow(rows, scanNode)
	if err != nil {
		return Node{}, mapError(err)
	}
	return n, changed(ctx, tx, org, "node", "create", n.ID, map[string]any{"name": n.Name, "parent_id": parentString(parent)})
}

func parentString(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

// CreateNode creates a node under parent (uuid.Nil for the top).
func (s *Store) CreateNode(ctx context.Context, org, parent uuid.UUID, name string) (Node, error) {
	var n Node
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		n, err = CreateNodeTx(ctx, tx, org, parent, name)
		return err
	})
	return n, err
}

// GetNode returns one node of org.
func (s *Store) GetNode(ctx context.Context, org, id uuid.UUID) (Node, error) {
	var n Node
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		n, err = pgx.CollectExactlyOneRow(rows, scanNode)
		return err
	})
	return n, err
}

// ListNodes returns one page of the nodes of org in creation order: the
// whole tree, which clients assemble from parent identifiers.
func (s *Store) ListNodes(ctx context.Context, org uuid.UUID, p iam.Page) ([]Node, string, error) {
	limit := limitOf(p)
	var out []Node
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+nodeColumns+`,
				(SELECT count(*) FROM assets a WHERE a.org_id = nodes.org_id AND a.node_id = nodes.id)
			FROM nodes WHERE org_id = $1 AND id > $2 ORDER BY id LIMIT $3`, org, p.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Node, error) {
			var n Node
			err := row.Scan(&n.ID, &n.OrgID, &n.ParentID, &n.Name, &n.CreatedAt, &n.UpdatedAt, &n.Assets)
			return n, err
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(n Node) uuid.UUID { return n.ID })
	return out, next, nil
}

// NodeUpdate holds the fields to change; nil fields are kept. Parent
// uuid.Nil moves the node to the top of the tree.
type NodeUpdate struct {
	Name   *string
	Parent *uuid.UUID
}

// UpdateNode renames or moves a node. Moving a node below itself or below
// one of its descendants is refused (ErrInvalid).
func (s *Store) UpdateNode(ctx context.Context, org, id uuid.UUID, up NodeUpdate) (Node, error) {
	if up.Name == nil && up.Parent == nil {
		return Node{}, iam.ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !validName(v, 128, false) {
			return Node{}, iam.ErrInvalid
		}
		up.Name = &v
	}
	var n Node
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var parent *uuid.UUID
		if up.Parent != nil {
			if err := lockTree(ctx, tx, org); err != nil {
				return err
			}
			parent = nullID(*up.Parent)
			if parent != nil {
				// The new parent must not be the node or one of its
				// descendants: walk up from the new parent.
				var cycle bool
				if err := tx.QueryRow(ctx, `WITH RECURSIVE up(id, parent_id) AS (
						SELECT id, parent_id FROM nodes WHERE org_id = $1 AND id = $2
						UNION ALL
						SELECT n.id, n.parent_id FROM nodes n JOIN up ON n.id = up.parent_id WHERE n.org_id = $1)
					SELECT EXISTS (SELECT 1 FROM up WHERE id = $3)`, org, *parent, id).Scan(&cycle); err != nil {
					return err
				}
				if cycle {
					return iam.ErrInvalid
				}
			}
		}
		rows, err := tx.Query(ctx, `UPDATE nodes SET
				name = COALESCE($3, name),
				parent_id = CASE WHEN $4 THEN $5 ELSE parent_id END,
				updated_at = $6
			WHERE org_id = $1 AND id = $2 RETURNING `+nodeColumns,
			org, id, up.Name, up.Parent != nil, parent, now())
		if err != nil {
			return err
		}
		if n, err = pgx.CollectExactlyOneRow(rows, scanNode); err != nil {
			return err
		}
		return changed(ctx, tx, org, "node", "update", id,
			map[string]any{"fields": fieldNames(map[string]bool{"name": up.Name != nil, "parent_id": up.Parent != nil})})
	})
	return n, err
}

// DeleteNode deletes an empty node: one with no child node and no asset
// (ErrNotEmpty otherwise).
func (s *Store) DeleteNode(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if err := lockTree(ctx, tx, org); err != nil {
			return err
		}
		// Lock the node, so no asset or child is added under it meanwhile.
		var name string
		if err := tx.QueryRow(ctx, "SELECT name FROM nodes WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&name); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM nodes WHERE org_id = $1 AND parent_id = $2)
			OR EXISTS (SELECT 1 FROM assets WHERE org_id = $1 AND node_id = $2)
			OR EXISTS (SELECT 1 FROM access_policy_targets WHERE org_id = $1 AND node_id = $2)
			OR EXISTS (SELECT 1 FROM command_policy_targets WHERE org_id = $1 AND node_id = $2)
			OR EXISTS (SELECT 1 FROM masking_policy_targets WHERE org_id = $1 AND node_id = $2)`, org, id).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrNotEmpty
		}
		if _, err := tx.Exec(ctx, "DELETE FROM nodes WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "node", "delete", id, map[string]any{"name": name})
	})
}
