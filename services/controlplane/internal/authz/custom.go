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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// Custom roles (ADR-0045): an organization defines a role by choosing
// permissions among the assignable ones. Defining or changing one is an
// Enterprise Basic function (ADR-0098), the Enterprise build's
// CustomRoleEditor; the core keeps what exists working (bindings, the
// permissions they give, listing, deleting) in every build.

// CustomRoleEditor defines and changes custom roles: the Enterprise
// build's.
type CustomRoleEditor interface {
	// CreateCustomRole defines a role in org. by is the acting user.
	CreateCustomRole(ctx context.Context, org uuid.UUID, name, description string, perms []Permission, by uuid.UUID) (CustomRole, error)
	// UpdateCustomRole changes a custom role. New permissions apply at once
	// to everyone the role is bound to.
	UpdateCustomRole(ctx context.Context, org, id uuid.UUID, up CustomRoleUpdate) (CustomRole, error)
}

// MaxCustomRoles is the number of custom roles an organization may define.
const MaxCustomRoles = 200

// Errors of custom roles.
var (
	ErrNameTaken = errors.New("role name already in use")
	ErrInUse     = errors.New("role still bound")
	ErrTooMany   = errors.New("too many custom roles")
)

// assignable lists, in display order, the permissions a custom role may
// hold. Three organization permissions are left out because each is a way
// to every other right: roles:write (give oneself org_admin), and the two
// that decide how people sign in, directories:write and
// identity_providers:write (an identity source can vouch for any account).
// They stay with org_admin. Installation permissions are never assignable.
var assignable = []Permission{
	OrgUpdate,
	MembersRead, MembersWrite,
	GroupsRead, GroupsWrite,
	RolesRead,
	AssetsRead, AssetsWrite, AssetsDisable, AssetsDelete, HistoryErase,
	AccountsRead, AccountsWrite, SecretsWrite, SecretsExport,
	PoliciesRead, PoliciesWrite,
	SessionsRead, SessionsTerminate, SessionsMonitor, RecordingsRead, RecordingsExport,
	AuditRead,
	DirectoriesRead, IdentityProvidersRead,
	// Panic mode (ADR-0046): a SOC team's role may freeze and lift without
	// administering anything.
	PanicFreeze, PanicLift,
	// Premium Access Workflow (ADR-0075).
	AccessRequestsRead, AccessRequestsConfigure,
	// Premium Compliance Center (ADR-0079).
	ComplianceRead, ComplianceManage,
	// Premium Security Intelligence (ADR-0087).
	SecurityRead, SecurityManage,
}

// implied maps a permission to the read it is useless without: a custom
// role that holds the first always holds the second.
var implied = map[Permission]Permission{
	MembersWrite:      MembersRead,
	GroupsWrite:       GroupsRead,
	AssetsWrite:       AssetsRead,
	AssetsDisable:     AssetsRead,
	AssetsDelete:      AssetsRead,
	HistoryErase:      AssetsDelete, // erased only with its asset
	AccountsWrite:     AccountsRead,
	SecretsWrite:      AccountsRead,
	SecretsExport:     AccountsRead,
	PoliciesWrite:     PoliciesRead,
	SessionsTerminate: SessionsRead,
	SessionsMonitor:   SessionsRead,
	RecordingsRead:    SessionsRead,
	RecordingsExport:  RecordingsRead,
	// Workflows name members, groups and accounts by ID.
	AccessRequestsConfigure: AccessRequestsRead,
	ComplianceManage:        ComplianceRead,
	SecurityManage:          SecurityRead,
}

// AssignablePermissions lists the permissions a custom role may hold, in
// display order.
func AssignablePermissions() []Permission { return slices.Clone(assignable) }

// Assignable reports whether a custom role may hold p.
func Assignable(p Permission) bool { return slices.Contains(assignable, p) }

// NormalizePermissions validates the permissions of a custom role and returns them
// without duplicates, with the reads they imply, in display order.
func NormalizePermissions(perms []Permission) ([]Permission, error) {
	set := Set{}
	for _, p := range perms {
		if !Assignable(p) {
			return nil, ErrInvalid
		}
		set[p] = struct{}{}
		// Implied reads imply theirs (recordings:export, recordings:read,
		// sessions:read).
		for r, ok := implied[p]; ok; r, ok = implied[r] {
			set[r] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil, ErrInvalid
	}
	out := make([]Permission, 0, len(set))
	for _, p := range assignable {
		if set.Has(p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// ValidRoleName reports whether name may name a custom role.
func ValidRoleName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 100 || name != strings.TrimSpace(name) {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// CustomRole is a role an organization defined.
type CustomRole struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Permissions []Permission
	// Bindings counts the members and groups the role is bound to.
	Bindings  int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CustomRoleColumns are the columns ScanCustomRole reads, from custom_roles c.
const CustomRoleColumns = `c.id, c.org_id, c.name, c.description, c.permissions, c.created_at, c.updated_at,
	(SELECT count(*) FROM role_bindings b WHERE b.org_id = c.org_id AND b.custom_role_id = c.id)`

// ScanCustomRole reads a custom role.
func ScanCustomRole(row pgx.Row) (CustomRole, error) {
	var r CustomRole
	var perms []string
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.Description, &perms, &r.CreatedAt, &r.UpdatedAt, &r.Bindings)
	// What the code no longer knows grants nothing and is not shown.
	for _, p := range perms {
		if Assignable(Permission(p)) {
			r.Permissions = append(r.Permissions, Permission(p))
		}
	}
	return r, err
}

// RoleCounts counts, for each built-in role, the members and groups it is
// bound to in org.
func (s *Service) RoleCounts(ctx context.Context, org uuid.UUID) (map[Role]int, error) {
	out := map[Role]int{}
	if org == uuid.Nil {
		return out, nil
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT role, count(*) FROM role_bindings WHERE org_id = $1 AND role IS NOT NULL GROUP BY role`, org)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r string
			var n int
			if err := rows.Scan(&r, &n); err != nil {
				return err
			}
			out[Role(r)] = n
		}
		return rows.Err()
	})
	return out, err
}

// CustomRoles lists the custom roles of org, by name.
func (s *Service) CustomRoles(ctx context.Context, org uuid.UUID) ([]CustomRole, error) {
	if org == uuid.Nil {
		return nil, ErrNotFound
	}
	var out []CustomRole
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+CustomRoleColumns+" FROM custom_roles c WHERE c.org_id = $1 ORDER BY lower(c.name), c.id", org)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CustomRole, error) { return ScanCustomRole(r) })
		return err
	})
	return out, err
}

// CustomRoleUpdate changes a custom role; nil fields are kept.
type CustomRoleUpdate struct {
	Name        *string
	Description *string
	Permissions *[]Permission
}

// DeleteCustomRole removes a custom role nobody holds; ErrInUse otherwise.
func (s *Service) DeleteCustomRole(ctx context.Context, org, id uuid.UUID) error {
	if org == uuid.Nil {
		return ErrNotFound
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		r := CustomRole{ID: id, OrgID: org}
		err := tx.QueryRow(ctx, "DELETE FROM custom_roles WHERE org_id = $1 AND id = $2 RETURNING name", org, id).Scan(&r.Name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return RecordCustomRole(ctx, tx, "delete", r, nil)
	})
	return MapCustomError(err)
}

// BindCustom grants a custom role of org to a member (user) or a group.
// Exactly one of user and group must be set.
func (s *Service) BindCustom(ctx context.Context, org, role, user, group, by uuid.UUID) (Binding, error) {
	if role == uuid.Nil || (user == uuid.Nil) == (group == uuid.Nil) || org == uuid.Nil {
		return Binding{}, ErrInvalid
	}
	b := Binding{ID: uuid.Must(uuid.NewV7()), OrgID: org, CustomRoleID: role, UserID: user, GroupID: group}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := refuseExternal(ctx, tx, org, user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO role_bindings (id, org_id, custom_role_id, user_id, group_id, created_by)
			VALUES ($1, $2, $3, $4, $5, $6)`, b.ID, org, role, nilIfZero(user), nilIfZero(group), nilIfZero(by))
		if err != nil {
			return err
		}
		return recordBinding(ctx, tx, "bind", b)
	})
	return b, mapError(err)
}

// UserCustomRoles returns the names of the custom roles bound to user in
// org, and of those that come from their active groups there.
func (s *Service) UserCustomRoles(ctx context.Context, org, user uuid.UUID) (direct, viaGroups []string, err error) {
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT c.name, b.user_id IS NOT NULL, lower(c.name) FROM role_bindings b
			JOIN custom_roles c ON c.org_id = b.org_id AND c.id = b.custom_role_id
			WHERE b.org_id = $1 AND `+subjectClause+` ORDER BY 3, 1`, org, user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name, sortKey string
			var mine bool
			if err := rows.Scan(&name, &mine, &sortKey); err != nil {
				return err
			}
			if mine {
				direct = append(direct, name)
			} else {
				viaGroups = append(viaGroups, name)
			}
		}
		return rows.Err()
	})
	return direct, viaGroups, err
}

// HoldsRoleIn reports whether user holds a role in org, built-in or custom,
// directly or through an active group. Changing such a member's password
// or membership needs roles:write (ADR-0045): a custom role may hold
// members:write, and resetting an administrator's password would be a way
// to become one.
func (s *Service) HoldsRoleIn(ctx context.Context, org, user uuid.UUID) (bool, error) {
	var held bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM role_bindings b WHERE b.org_id = $1 AND `+subjectClause+`)`, org, user).Scan(&held)
	})
	return held, err
}

// subjectClause selects the bindings b of user $2 in organization $1:
// their own and those of their active groups.
const subjectClause = `(b.user_id = $2 OR b.group_id IN (
	SELECT m.group_id FROM group_members m
	JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id AND g.status = 'active'
	WHERE m.org_id = $1 AND m.user_id = $2))`

// customPermissions returns the permissions user holds in org through
// custom roles, filtered against the assignable ones.
func customPermissions(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) ([]Permission, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT unnest(c.permissions) FROM role_bindings b
		JOIN custom_roles c ON c.org_id = b.org_id AND c.id = b.custom_role_id
		WHERE b.org_id = $1 AND `+subjectClause, org, user)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[Permission])
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(p Permission) bool { return !Assignable(p) }), nil
}

// PermStrings are perms as strings.
func PermStrings(perms []Permission) []string {
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	return out
}

// RecordCustomRole records a change of custom role r in the audit trail.
func RecordCustomRole(ctx context.Context, tx pgx.Tx, action string, r CustomRole, changed []string) error {
	extra := map[string]any{"name": r.Name}
	if len(changed) > 0 {
		extra["changed"] = changed
	}
	if slices.Contains(changed, "permissions") {
		extra["permissions"] = PermStrings(r.Permissions)
	}
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: r.OrgID, Outcome: audit.Success, Target: map[string]string{"custom_role_id": r.ID.String()},
		Data: audit.Change("custom_role", action, r.ID, extra),
	})
}

// MapCustomError maps the database errors of custom roles.
func MapCustomError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return ErrNameTaken
		case "23503":
			return ErrInUse
		case "23514":
			return ErrInvalid
		}
	}
	return err
}
