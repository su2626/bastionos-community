// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Group is a set of users of one organization. Access policies target
// groups (EP-AUTHZ-02); directory groups are mapped onto them (EP-IAM-06).
type Group struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// GroupCreate describes a new group. Names are unique per organization,
// ignoring case. Directory groups are mapped onto groups (EP-IAM-06), not
// imported as groups.
type GroupCreate struct {
	Name        string
	Description string
}

var groupNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$`)

func validDescription(s string) bool { return len([]rune(s)) <= 1000 }

const groupColumns = "id, org_id, name, description, status, created_at, updated_at"

func scanGroup(row pgx.CollectableRow) (Group, error) {
	var g Group
	err := row.Scan(&g.ID, &g.OrgID, &g.Name, &g.Description, &g.Status, &g.CreatedAt, &g.UpdatedAt)
	return g, err
}

// CreateGroup creates an active group in org.
func (s *Store) CreateGroup(ctx context.Context, org uuid.UUID, c GroupCreate) (Group, error) {
	var g Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		g, err = CreateGroupTx(ctx, tx, org, c)
		return err
	})
	return g, err
}

// CreateGroupTx is CreateGroup within tx, a transaction scoped to org.
func CreateGroupTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, c GroupCreate) (Group, error) {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.TrimSpace(c.Description)
	if !groupNameRE.MatchString(c.Name) || !validDescription(c.Description) {
		return Group{}, ErrInvalid
	}
	rows, err := tx.Query(ctx, `INSERT INTO groups (id, org_id, name, description)
		VALUES ($1, $2, $3, $4) RETURNING `+groupColumns, newID(), org, c.Name, c.Description)
	if err != nil {
		return Group{}, mapError(err)
	}
	g, err := pgx.CollectExactlyOneRow(rows, scanGroup)
	if err != nil {
		return Group{}, mapError(err)
	}
	return g, changed(ctx, tx, org, "group", "create", g.ID, map[string]any{"name": g.Name})
}

// GetGroup returns one group of org.
func (s *Store) GetGroup(ctx context.Context, org, id uuid.UUID) (Group, error) {
	var g Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+groupColumns+" FROM groups WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		g, err = pgx.CollectExactlyOneRow(rows, scanGroup)
		return err
	})
	return g, err
}

// foldFrom and foldTo give translate() each accented Latin letter and its
// plain letter, so that a search ignores accents as the console's own
// pickers do: group names are plain ASCII, but "équipe" finds "Equipe".
const (
	foldFrom = "ÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖØÙÚÛÜÝàáâãäåçèéêëìíîïñòóôõöøùúûüýÿĀāĂăĄąĆćĈĉĊċČčĎďĐđĒēĔĕĖėĘęĚěĜĝĞğĠġĢģĤĥĦħĨĩĪīĬĭĮįİıĴĵĶķĹĺĻļĽľĿŀŁłŃńŅņŇňŌōŎŏŐőŔŕŖŗŘřŚśŜŝŞşŠšŢţŤťŦŧŨũŪūŬŭŮůŰűŲųŴŵŶŷŸŹźŻżŽž"
	foldTo   = "AAAAAACEEEEIIIINOOOOOOUUUUYaaaaaaceeeeiiiinoooooouuuuyyAaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiJjKkLlLlLlLlLlNnNnNnOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZz"
)

// ListGroups returns one page of groups of org in creation order; q, when
// not empty, keeps those whose name contains it, ignoring case and accents.
func (s *Store) ListGroups(ctx context.Context, org uuid.UUID, p Page, q string) ([]Group, string, error) {
	limit := p.limit()
	var out []Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+groupColumns+` FROM groups
			WHERE org_id = $1 AND id > $2 AND ($4 = '' OR strpos(lower(translate(name, $5, $6)), lower(translate($4, $5, $6))) > 0)
			ORDER BY id LIMIT $3`, org, p.After, limit+1, q, foldFrom, foldTo)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanGroup)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(g Group) uuid.UUID { return g.ID })
	return out, next, nil
}

// GroupUpdate holds the fields to change; nil fields are kept.
type GroupUpdate struct {
	Name        *string
	Description *string
	Status      *string
}

// UpdateGroup renames, describes, disables or re-enables a group. A
// disabled group grants nothing (EP-AUTHZ-02) but keeps its memberships.
func (s *Store) UpdateGroup(ctx context.Context, org, id uuid.UUID, up GroupUpdate) (Group, error) {
	var g Group
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		g, err = UpdateGroupTx(ctx, tx, org, id, up)
		return err
	})
	return g, err
}

// UpdateGroupTx is UpdateGroup inside tx, scoped to org, for a caller that
// must commit other rows with the change.
func UpdateGroupTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, up GroupUpdate) (Group, error) {
	if up.Name == nil && up.Description == nil && up.Status == nil {
		return Group{}, ErrInvalid
	}
	if up.Name != nil {
		v := strings.TrimSpace(*up.Name)
		if !groupNameRE.MatchString(v) {
			return Group{}, ErrInvalid
		}
		up.Name = &v
	}
	if up.Description != nil {
		v := strings.TrimSpace(*up.Description)
		if !validDescription(v) {
			return Group{}, ErrInvalid
		}
		up.Description = &v
	}
	if up.Status != nil && !validStatus(*up.Status) {
		return Group{}, ErrInvalid
	}
	var g Group
	err := func() error {
		rows, err := tx.Query(ctx, `UPDATE groups SET
				name = COALESCE($3, name),
				description = COALESCE($4, description),
				status = COALESCE($5, status),
				updated_at = $6
			WHERE org_id = $1 AND id = $2 RETURNING `+groupColumns,
			org, id, up.Name, up.Description, up.Status, now())
		if err != nil {
			return err
		}
		if g, err = pgx.CollectExactlyOneRow(rows, scanGroup); err != nil {
			return err
		}
		extra := map[string]any{"fields": fieldNames(map[string]bool{"name": up.Name != nil, "description": up.Description != nil, "status": up.Status != nil})}
		if up.Status != nil {
			extra["status"] = *up.Status
		}
		return changed(ctx, tx, org, "group", "update", g.ID, extra)
	}()
	return g, mapError(err)
}

// Membership links a user to a group, with the origin of the grant.
type Membership struct {
	GroupID   uuid.UUID
	UserID    uuid.UUID
	Source    string
	CreatedAt time.Time
}

func validMembershipSource(s string) bool {
	return s == MembershipManual || s == MembershipDirectory || s == MembershipSSO
}

func scanMembership(row pgx.CollectableRow) (Membership, error) {
	var m Membership
	err := row.Scan(&m.GroupID, &m.UserID, &m.Source, &m.CreatedAt)
	return m, err
}

// AddGroupMember grants membership of group to user from source. It is
// idempotent. The user must be a member of org: otherwise, or for a group
// of another organization, it returns ErrNotFound.
func (s *Store) AddGroupMember(ctx context.Context, org, group, user uuid.UUID, source string) error {
	if !validMembershipSource(source) {
		return ErrInvalid
	}
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO group_members (org_id, group_id, user_id, source)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, org, group, user, source)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return changed(ctx, tx, org, "group_member", "add", group, map[string]any{"user_id": user.String(), "source": source})
	})
}

// RemoveGroupMember revokes the membership granted by source only: removing a
// directory membership leaves a manual grant in place, and the reverse.
// It returns ErrNotFound when there was no such membership.
func (s *Store) RemoveGroupMember(ctx context.Context, org, group, user uuid.UUID, source string) error {
	if !validMembershipSource(source) {
		return ErrInvalid
	}
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM group_members
			WHERE org_id = $1 AND group_id = $2 AND user_id = $3 AND source = $4`, org, group, user, source)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return changed(ctx, tx, org, "group_member", "remove", group, map[string]any{"user_id": user.String(), "source": source})
	})
}

// ListGroupMembers returns the memberships of a group, ordered by user.
func (s *Store) ListGroupMembers(ctx context.Context, org, group uuid.UUID) ([]Membership, error) {
	return s.memberships(ctx, org, "group_id = $2", group)
}

// UserGroupMemberships returns the group memberships of a user in org,
// ordered by group.
func (s *Store) UserGroupMemberships(ctx context.Context, org, user uuid.UUID) ([]Membership, error) {
	return s.memberships(ctx, org, "user_id = $2", user)
}

func (s *Store) memberships(ctx context.Context, org uuid.UUID, where string, id uuid.UUID) ([]Membership, error) {
	var out []Membership
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT group_id, user_id, source, created_at FROM group_members
			WHERE org_id = $1 AND `+where+` ORDER BY group_id, user_id, source`, org, id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanMembership)
		return err
	})
	return out, err
}

// ActiveGroupIDs returns the IDs of the active groups of org an active
// user belongs to, whatever the source: the input of authorization
// decisions. A disabled user belongs to no group.
func (s *Store) ActiveGroupIDs(ctx context.Context, org, user uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT g.id FROM group_members m
			JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id AND g.status = 'active'
			JOIN users u ON u.id = m.user_id AND u.status = 'active'
			WHERE m.org_id = $1 AND m.user_id = $2 ORDER BY g.id`, org, user)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return out, err
}
