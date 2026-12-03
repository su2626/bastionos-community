// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Supervision scopes (ADR-0069). The session permissions (sessions:read,
// sessions:monitor, sessions:terminate, recordings:read) say what a holder
// may do; the scope says over whom. org_admin and org_auditor, and the
// installation's administrators and auditors, see the whole organization.
// Everyone else who holds a session permission, through org_supervisor or
// a custom role, sees their own sessions and those of the people they
// oversee through supervision links, and nothing else.
//
// A link makes a supervisor (a member, or each member of a group) oversee
// a member, each member of a group, or the whole organization. Links
// chain: overseeing someone who supervises others means overseeing them
// too, at any depth. Groups count while they are active.

// MaxSupervisionLinks bounds the links of an organization.
const MaxSupervisionLinks = 20000

// SupervisionLinkEditor makes supervisors oversee members, groups or the
// whole organization: the Enterprise build's (ADR-0098, Enterprise
// Standard). Links that exist keep their effect, and can be listed and
// removed, in every build.
type SupervisionLinkEditor interface {
	// AddSupervisionLink makes a supervisor oversee a target. Exactly one of
	// l.SupervisorUser and l.SupervisorGroup, and one of l.User, l.Group and
	// l.WholeOrg, must be set; a member or group that is not of org returns
	// ErrNotFound, a link that exists ErrConflict. by is the acting user.
	AddSupervisionLink(ctx context.Context, org uuid.UUID, l SupervisionLink, by uuid.UUID) (SupervisionLink, error)
}

// ErrTooManyLinks is returned beyond MaxSupervisionLinks.
var ErrTooManyLinks = errors.New("too many supervision links")

// Scope is whose sessions a caller may see in an organization.
type Scope struct {
	// All covers every member, past and present.
	All bool
	// Users is who is covered when not All: the caller and everyone they
	// oversee.
	Users []uuid.UUID
}

// Everyone is the scope of an organization-wide role.
var Everyone = Scope{All: true}

// Covers reports whether the sessions of user are in the scope.
func (s Scope) Covers(user uuid.UUID) bool { return s.All || slices.Contains(s.Users, user) }

// Within is the users a list must be narrowed to: nil for everyone, never
// nil otherwise.
func (s Scope) Within() []uuid.UUID {
	if s.All {
		return nil
	}
	if s.Users == nil {
		return []uuid.UUID{}
	}
	return s.Users
}

// orgWideRoles see every session of their organization.
var orgWideRoles = []string{string(RoleOrgAdmin), string(RoleOrgAuditor)}

// activeMemberships is the (user, group) pairs of the active groups of $1.
const activeMemberships = `SELECT m.user_id, m.group_id FROM group_members m
	JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id AND g.status = 'active'
	WHERE m.org_id = $1`

// Oversight returns whose sessions user may see in org: everyone when they
// hold an organization-wide role there, or reach a whole-organization link;
// otherwise themselves and everyone their links reach. It says nothing of
// what they may do with them: the permissions decide that.
func (s *Service) Oversight(ctx context.Context, org, user uuid.UUID) (Scope, error) {
	if org == uuid.Nil || user == uuid.Nil {
		return Scope{Users: []uuid.UUID{}}, nil
	}
	var out Scope
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var external bool
		err := tx.QueryRow(ctx, "SELECT external FROM org_members WHERE org_id = $1 AND user_id = $2", org, user).Scan(&external)
		if errors.Is(err, pgx.ErrNoRows) {
			// Not a member: an installation caller, whose scope the API
			// decides; nobody here.
			out.Users = []uuid.UUID{}
			return nil
		} else if err != nil {
			return err
		}
		if !external {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM role_bindings b
				WHERE b.org_id = $1 AND b.role = ANY($3) AND `+subjectClause+`)`, org, user, orgWideRoles).Scan(&out.All); err != nil || out.All {
				return err
			}
		}
		rows, err := tx.Query(ctx, `WITH RECURSIVE
			mg AS MATERIALIZED (`+activeMemberships+`),
			seen(user_id) AS (
				SELECT $2::uuid
				UNION
				SELECT x.user_id FROM seen s
				JOIN supervision_links l ON l.org_id = $1 AND NOT l.whole_org AND (l.supervisor_user_id = s.user_id
					OR l.supervisor_group_id IN (SELECT mg.group_id FROM mg WHERE mg.user_id = s.user_id))
				CROSS JOIN LATERAL (
					SELECT l.user_id AS user_id WHERE l.user_id IS NOT NULL
					UNION ALL
					SELECT mg.user_id FROM mg WHERE l.group_id IS NOT NULL AND mg.group_id = l.group_id) x
			)
			SELECT user_id FROM seen`, org, user)
		if err != nil {
			return err
		}
		if out.Users, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `WITH mg AS (`+activeMemberships+`)
			SELECT EXISTS (SELECT 1 FROM supervision_links l WHERE l.org_id = $1 AND l.whole_org
				AND (l.supervisor_user_id = ANY($2) OR l.supervisor_group_id IN (SELECT mg.group_id FROM mg WHERE mg.user_id = ANY($2))))`,
			org, out.Users).Scan(&out.All)
	})
	if err != nil {
		return Scope{}, err
	}
	if out.All {
		out.Users = nil
	}
	return out, nil
}

// SupervisionLink is one link: a supervisor, a member or a group, oversees
// a member, a group or the whole organization.
type SupervisionLink struct {
	ID              uuid.UUID
	OrgID           uuid.UUID
	SupervisorUser  uuid.UUID // zero for a group of supervisors
	SupervisorGroup uuid.UUID
	User            uuid.UUID // the target, one of User, Group and WholeOrg
	Group           uuid.UUID
	WholeOrg        bool
	CreatedAt       time.Time
	// Names, for display: a username or a group name.
	SupervisorName string
	TargetName     string
}

// LinkFilter narrows ListSupervisionLinks.
type LinkFilter struct {
	// Subject keeps the links where this member or group is the
	// supervisor or the target.
	Subject uuid.UUID
	// Query keeps the links where a name contains it, ignoring case.
	Query string
}

// LinkColumns are the columns ScanLink reads, from supervision_links l
// and the names of both sides.
const LinkColumns = `l.id, l.org_id, coalesce(l.supervisor_user_id, '00000000-0000-0000-0000-000000000000'),
	coalesce(l.supervisor_group_id, '00000000-0000-0000-0000-000000000000'),
	coalesce(l.user_id, '00000000-0000-0000-0000-000000000000'),
	coalesce(l.group_id, '00000000-0000-0000-0000-000000000000'), l.whole_org, l.created_at,
	coalesce(su.username, sg.name, ''), coalesce(tu.username, tg.name, '')
	FROM supervision_links l
	LEFT JOIN users su ON su.id = l.supervisor_user_id
	LEFT JOIN groups sg ON sg.org_id = l.org_id AND sg.id = l.supervisor_group_id
	LEFT JOIN users tu ON tu.id = l.user_id
	LEFT JOIN groups tg ON tg.org_id = l.org_id AND tg.id = l.group_id`

// ScanLink reads a supervision link.
func ScanLink(row pgx.CollectableRow) (SupervisionLink, error) {
	var l SupervisionLink
	err := row.Scan(&l.ID, &l.OrgID, &l.SupervisorUser, &l.SupervisorGroup, &l.User, &l.Group, &l.WholeOrg, &l.CreatedAt,
		&l.SupervisorName, &l.TargetName)
	return l, err
}

// ListSupervisionLinks returns one page of the links of org narrowed by f,
// by ID (time order), after the ID after, at most limit (1 to 500).
func (s *Service) ListSupervisionLinks(ctx context.Context, org uuid.UUID, f LinkFilter, after uuid.UUID, limit int) ([]SupervisionLink, bool, error) {
	f.Query = strings.TrimSpace(f.Query)
	if org == uuid.Nil || utf8.RuneCountInString(f.Query) > 200 || !utf8.ValidString(f.Query) || strings.ContainsRune(f.Query, 0) {
		return nil, false, ErrInvalid
	}
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var out []SupervisionLink
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+LinkColumns+`
			WHERE l.org_id = $1 AND l.id > $2
			AND ($3 = '00000000-0000-0000-0000-000000000000'::uuid OR $3 IN (l.supervisor_user_id, l.supervisor_group_id, l.user_id, l.group_id))
			AND ($4 = '' OR strpos(lower(concat_ws(' ', su.username, su.display_name, sg.name, tu.username, tu.display_name, tg.name)), lower($4)) > 0)
			ORDER BY l.id LIMIT $5`, org, after, f.Subject, f.Query, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, ScanLink)
		return err
	})
	if err != nil {
		return nil, false, mapError(err)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// RemoveSupervisionLink removes a link of org.
func (s *Service) RemoveSupervisionLink(ctx context.Context, org, id uuid.UUID) error {
	if org == uuid.Nil {
		return ErrNotFound
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+LinkColumns+" WHERE l.org_id = $1 AND l.id = $2", org, id)
		if err != nil {
			return err
		}
		l, err := pgx.CollectExactlyOneRow(rows, ScanLink)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM supervision_links WHERE org_id = $1 AND id = $2", org, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 { // removed meanwhile
			return ErrNotFound
		}
		return RecordLink(ctx, tx, "delete", l)
	})
	return mapError(err)
}

// RecordLink audits a link created or removed.
func RecordLink(ctx context.Context, tx pgx.Tx, action string, l SupervisionLink) error {
	extra := map[string]any{}
	target := map[string]string{"supervision_link_id": l.ID.String()}
	if l.SupervisorUser != uuid.Nil {
		extra["supervisor_user_id"] = l.SupervisorUser.String()
	} else {
		extra["supervisor_group_id"] = l.SupervisorGroup.String()
	}
	switch {
	case l.User != uuid.Nil:
		extra["user_id"], target["user_id"] = l.User.String(), l.User.String()
	case l.Group != uuid.Nil:
		extra["group_id"], target["group_id"] = l.Group.String(), l.Group.String()
	default:
		extra["whole_org"] = true
	}
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: l.OrgID, Outcome: audit.Success, Target: target,
		Data: audit.Change("supervision_link", action, l.ID, extra),
	})
}

// Overseen returns one page of the members in scope, by username, those
// whose username or display name contains q, after the username after,
// and how many members are in scope in all.
func (s *Service) Overseen(ctx context.Context, org uuid.UUID, scope Scope, q, after string, limit int) (page []iam.User, more bool, total int, err error) {
	q = strings.TrimSpace(q)
	if utf8.RuneCountInString(q) > 200 || !utf8.ValidString(q) || strings.ContainsRune(q, 0) || strings.ContainsRune(after, 0) {
		return nil, false, 0, ErrInvalid
	}
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var out []iam.User
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM org_members m WHERE m.org_id = $1 AND ($2::uuid[] IS NULL OR m.user_id = ANY($2))`,
			org, scope.Within()).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT u.id, u.username, u.display_name, u.status FROM org_members m
			JOIN users u ON u.id = m.user_id
			WHERE m.org_id = $1 AND ($2::uuid[] IS NULL OR u.id = ANY($2)) AND u.username > $3
			AND ($4 = '' OR strpos(lower(u.username || ' ' || u.display_name), lower($4)) > 0)
			ORDER BY u.username LIMIT $5`, org, scope.Within(), after, q, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (iam.User, error) {
			var u iam.User
			return u, r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Status)
		})
		return err
	})
	if err != nil {
		return nil, false, 0, err
	}
	if more = len(out) > limit; more {
		out = out[:limit]
	}
	return out, more, total, nil
}
