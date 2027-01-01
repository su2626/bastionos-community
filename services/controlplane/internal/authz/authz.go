// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package authz is the administrative RBAC of the control plane
// (EP-AUTHZ-01, ADR-0006, ADR-0020).
//
// Built-in roles are sets of permissions, granted per organization to a
// member or to a group through role bindings. Every member implicitly has
// the "member" permissions of their organization. Roles bound in the system
// organization also carry installation-wide permissions (managing
// organizations and users). Access to assets is a different model, access
// policies (EP-AUTHZ-02).
//
// Decisions fail closed: a disabled user, a non-member, or a member of a
// disabled organization holds no organization permission.
package authz

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Permission names an administrative action.
type Permission string

// Organization permissions: evaluated in the organization a request acts
// in.
const (
	OrgRead      Permission = "organization:read"
	OrgUpdate    Permission = "organization:update"
	MembersRead  Permission = "members:read"
	MembersWrite Permission = "members:write"
	GroupsRead   Permission = "groups:read"
	GroupsWrite  Permission = "groups:write"
	RolesRead    Permission = "roles:read"
	RolesWrite   Permission = "roles:write"
	AuditRead    Permission = "audit:read"
	// Inventory (EP-INV-01): nodes and assets, and the accounts on them.
	AssetsRead  Permission = "assets:read"
	AssetsWrite Permission = "assets:write"
	// Disabling and re-enabling an asset, which its deletion asks first
	// (ADR-0165).
	AssetsDisable Permission = "assets:disable"
	// Approving the deletion of an asset, with its accounts and their
	// secrets (anyone who sees it may ask, ADR-0165), and erasing its
	// sessions, recordings and commands with it (ADR-0164).
	AssetsDelete  Permission = "assets:delete"
	HistoryErase  Permission = "history:erase"
	AccountsRead  Permission = "accounts:read"
	AccountsWrite Permission = "accounts:write"
	// Account secrets (EP-SEC-02): store and remove, never read.
	SecretsWrite Permission = "secrets:write"
	// SecretsExport reads them, only to export the accounts with their
	// secrets encrypted with a passphrase (ADR-0132).
	SecretsExport Permission = "secrets:export"
	// Access policies (EP-AUTHZ-02): who may connect to what.
	PoliciesRead  Permission = "policies:read"
	PoliciesWrite Permission = "policies:write"
	// Connections through the gateways (EP-SSH-05): history, and ending an
	// open connection.
	SessionsRead      Permission = "sessions:read"
	SessionsTerminate Permission = "sessions:terminate"
	SessionsMonitor   Permission = "sessions:monitor"
	RecordingsRead    Permission = "recordings:read"
	// RecordingsExport makes videos of recordings with Compliance Center
	// (ADR-0136): a copy that leaves the bastion, so a right of its own.
	RecordingsExport Permission = "recordings:export"
	// LDAP and Active Directory synchronization (EP-IAM-04, ADR-0029).
	DirectoriesRead  Permission = "directories:read"
	DirectoriesWrite Permission = "directories:write"
	// Single sign-on identity providers (EP-IAM-03, ADR-0031).
	IdentityProvidersRead  Permission = "identity_providers:read"
	IdentityProvidersWrite Permission = "identity_providers:write"
	// Panic mode (ADR-0027, ADR-0046): freeze the organization, one of its
	// members or one of its assets, and lift such a freeze.
	PanicFreeze Permission = "panic:freeze"
	PanicLift   Permission = "panic:lift"
	// Premium Access Workflow (ADR-0075): every access request of the
	// organization, and the approval workflows. Asking and approving need
	// none: an approver is named by a workflow.
	AccessRequestsRead      Permission = "access_requests:read"
	AccessRequestsConfigure Permission = "access_requests:configure"
	// Premium Compliance Center (ADR-0079): read the evidence packs and
	// the recertification campaigns, and launch them. Reviewing needs
	// none: a reviewer is named by a campaign.
	ComplianceRead   Permission = "compliance:read"
	ComplianceManage Permission = "compliance:manage"
	// Premium Security Intelligence (ADR-0087): read the findings, and
	// acknowledge or resolve them.
	SecurityRead   Permission = "security:read"
	SecurityManage Permission = "security:manage"
)

// Installation permissions: only granted by roles bound in the system
// organization.
const (
	InstallOrgsRead   Permission = "installation:organizations:read"
	InstallOrgsWrite  Permission = "installation:organizations:write"
	InstallUsersRead  Permission = "installation:users:read"
	InstallUsersWrite Permission = "installation:users:write"
	InstallAuditRead  Permission = "installation:audit:read"
	// The installation's license (EP-LIC-02).
	InstallLicenseRead  Permission = "installation:license:read"
	InstallLicenseWrite Permission = "installation:license:write"
	// The console's branding (ADR-0104); reading it is public.
	InstallBrandingWrite Permission = "installation:branding:write"
	// Panic mode (ADR-0046): trigger the full freeze, see every freeze and
	// the lift quorum, choose the key holders.
	InstallPanicFreeze    Permission = "installation:panic:freeze"
	InstallPanicRead      Permission = "installation:panic:read"
	InstallPanicConfigure Permission = "installation:panic:configure"
	// Audit export (ADR-0050): see the destinations and their health,
	// choose them.
	InstallAuditExportRead  Permission = "installation:audit-export:read"
	InstallAuditExportWrite Permission = "installation:audit-export:write"
	// Security alerts by SMS (ADR-0101): see the provider, recipients and
	// deliveries; change them and send a test.
	InstallAlertsRead  Permission = "installation:alerts:read"
	InstallAlertsWrite Permission = "installation:alerts:write"
	// Operations & HA (ADR-0080): see the installation's health, incidents
	// and drills; run drills and take diagnostics.
	InstallOperationsRead   Permission = "installation:operations:read"
	InstallOperationsManage Permission = "installation:operations:manage"
	// High availability (ADR-0144): see the hosts, make join tokens,
	// accept or refuse a host and forget one.
	InstallHAManage Permission = "installation:ha:manage"
	// The hosts' system settings (ADR-0156): see them and the hosts'
	// reports; change them.
	InstallSystemRead  Permission = "installation:system:read"
	InstallSystemWrite Permission = "installation:system:write"
)

// Role is a built-in role name.
type Role string

// Built-in roles. The database CHECK constraint lists the same names.
const (
	RoleOrgAdmin   Role = "org_admin"
	RoleOrgAuditor Role = "org_auditor"
	// Roles by function (ADR-0044): each administers one part of an
	// organization and reads what that part needs. They carry no
	// installation permission, even in the system organization.
	RoleOrgOperator      Role = "org_operator"       // inventory, accounts, secrets
	RoleOrgAccessManager Role = "org_access_manager" // groups and access policies
	RoleOrgSupervisor    Role = "org_supervisor"     // sessions and recordings
	// RoleOrgResponder freezes (ADR-0046); in the system organization it
	// also triggers the full freeze. It reads the members and the assets to
	// pick what to freeze, and the findings of Security Intelligence
	// (ADR-0087) that tell it when to.
	RoleOrgResponder Role = "org_responder"
)

var (
	memberPerms = []Permission{OrgRead}
	rolePerms   = map[Role][]Permission{
		RoleOrgAdmin: {OrgRead, OrgUpdate, MembersRead, MembersWrite, GroupsRead, GroupsWrite, RolesRead, RolesWrite, AuditRead,
			AssetsRead, AssetsWrite, AssetsDisable, AssetsDelete, HistoryErase, AccountsRead, AccountsWrite, SecretsWrite, SecretsExport, PoliciesRead, PoliciesWrite, SessionsRead, SessionsTerminate, SessionsMonitor, RecordingsRead,
			RecordingsExport, DirectoriesRead, DirectoriesWrite, IdentityProvidersRead, IdentityProvidersWrite, PanicFreeze, PanicLift,
			AccessRequestsRead, AccessRequestsConfigure, ComplianceRead, ComplianceManage, SecurityRead, SecurityManage},
		RoleOrgAuditor: {OrgRead, MembersRead, GroupsRead, RolesRead, AuditRead, AssetsRead, AccountsRead, PoliciesRead, SessionsRead, RecordingsRead,
			DirectoriesRead, IdentityProvidersRead, AccessRequestsRead, ComplianceRead, SecurityRead},
		RoleOrgOperator: {OrgRead, AssetsRead, AssetsWrite, AssetsDisable, AccountsRead, AccountsWrite, SecretsWrite},
		RoleOrgAccessManager: {OrgRead, MembersRead, GroupsRead, GroupsWrite, AssetsRead, AccountsRead, PoliciesRead, PoliciesWrite,
			AccessRequestsRead, AccessRequestsConfigure, ComplianceRead, ComplianceManage},
		RoleOrgSupervisor: {OrgRead, MembersRead, AssetsRead, AssetsDelete, SessionsRead, SessionsTerminate, SessionsMonitor, RecordingsRead, SecurityRead},
		// A responder acts on what Security Intelligence finds.
		RoleOrgResponder: {OrgRead, MembersRead, AssetsRead, PanicFreeze, SecurityRead, SecurityManage},
	}
	systemRolePerms = map[Role][]Permission{
		RoleOrgAdmin: {InstallOrgsRead, InstallOrgsWrite, InstallUsersRead, InstallUsersWrite, InstallAuditRead, InstallLicenseRead, InstallLicenseWrite,
			InstallBrandingWrite, InstallPanicFreeze, InstallPanicRead, InstallPanicConfigure, InstallAuditExportRead, InstallAuditExportWrite,
			InstallOperationsRead, InstallOperationsManage, InstallAlertsRead, InstallAlertsWrite, InstallHAManage,
			InstallSystemRead, InstallSystemWrite},
		RoleOrgAuditor: {InstallOrgsRead, InstallUsersRead, InstallAuditRead, InstallLicenseRead, InstallPanicRead,
			InstallAuditExportRead, InstallOperationsRead, InstallAlertsRead, InstallSystemRead},
		RoleOrgResponder: {InstallPanicFreeze, InstallPanicRead},
	}
)

// Roles lists the built-in roles.
func Roles() []Role {
	return []Role{RoleOrgAdmin, RoleOrgAuditor, RoleOrgOperator, RoleOrgAccessManager, RoleOrgSupervisor, RoleOrgResponder}
}

// ValidRole reports whether r is a built-in role.
func ValidRole(r Role) bool { _, ok := rolePerms[r]; return ok }

// RolePermissions returns the permissions role grants in an organization,
// including installation permissions when it is the system organization.
func RolePermissions(r Role, system bool) []Permission {
	out := slices.Clone(rolePerms[r])
	if system {
		out = append(out, systemRolePerms[r]...)
	}
	return out
}

// Errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("already bound")
	ErrInvalid   = errors.New("invalid binding")
	ErrLastAdmin = iam.ErrLastAdmin
	// ErrExternal: an external member holds no role (ADR-0043).
	ErrExternal = errors.New("the member is external")
)

// Set is a set of permissions.
type Set map[Permission]struct{}

// Has reports whether p is in the set.
func (s Set) Has(p Permission) bool { _, ok := s[p]; return ok }

// Service evaluates permissions and manages role bindings.
type Service struct {
	db  *store.DB
	iam *iam.Store
}

// New returns a service on db.
func New(db *store.DB) *Service { return &Service{db: db, iam: iam.New(db)} }

// Permissions returns what user may do in org, narrowed to the scope of
// the API token the request was made with, if any (ADR-0141).
func (s *Service) Permissions(ctx context.Context, org uuid.UUID, user iam.User) (Set, error) {
	set := Set{}
	if user.Status != iam.StatusActive || org == uuid.Nil {
		return set, nil
	}
	o, err := s.iam.GetOrganization(ctx, org)
	if errors.Is(err, iam.ErrNotFound) {
		return set, nil
	} else if err != nil {
		return nil, err
	}
	if o.Status != iam.StatusActive {
		return set, nil
	}
	var roles []Role
	var custom []Permission
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var external bool
		err := tx.QueryRow(ctx, "SELECT external FROM org_members WHERE org_id = $1 AND user_id = $2", org, user.ID).Scan(&external)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		for _, p := range memberPerms {
			set[p] = struct{}{}
		}
		if external {
			// An external member holds no role, whatever their groups hold
			// (ADR-0043).
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT b.role FROM role_bindings b
			WHERE b.org_id = $1 AND b.role IS NOT NULL AND `+subjectClause, org, user.ID)
		if err != nil {
			return err
		}
		if roles, err = pgx.CollectRows(rows, pgx.RowTo[Role]); err != nil {
			return err
		}
		custom, err = customPermissions(ctx, tx, org, user.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		for _, p := range RolePermissions(r, o.IsSystem) {
			set[p] = struct{}{}
		}
	}
	// Custom roles (ADR-0045) add organization permissions only.
	for _, p := range custom {
		set[p] = struct{}{}
	}
	// A request made with an API token holds no more than its scope
	// (ADR-0141).
	return narrow(ctx, org, user.ID, set), nil
}

// UserRoles returns the roles bound to user in org, and those that come
// from their active groups there, each without duplicates.
func (s *Service) UserRoles(ctx context.Context, org, user uuid.UUID) (direct, viaGroups []Role, err error) {
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT b.role, b.user_id IS NOT NULL FROM role_bindings b
			WHERE b.org_id = $1 AND b.role IS NOT NULL AND `+subjectClause+`
			ORDER BY 1`, org, user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Role
			var mine bool
			if err := rows.Scan(&r, &mine); err != nil {
				return err
			}
			if mine {
				direct = append(direct, r)
			} else {
				viaGroups = append(viaGroups, r)
			}
		}
		return rows.Err()
	})
	return direct, viaGroups, err
}

// HoldsAnyRole reports whether user holds a role, built-in or custom, directly or
// through an active group, in any active organization they belong to: the
// administrators who must use a second factor (ADR-0022).
func (s *Service) HoldsAnyRole(ctx context.Context, user uuid.UUID) (bool, error) {
	orgs, err := s.iam.UserOrganizations(ctx, user)
	if err != nil {
		return false, err
	}
	for _, org := range orgs {
		var held bool
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM role_bindings b
				WHERE b.org_id = $1 AND (b.user_id = $2 OR b.group_id IN (
					SELECT m.group_id FROM group_members m
					JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id AND g.status = 'active'
					WHERE m.org_id = $1 AND m.user_id = $2)))`, org, user).Scan(&held)
		})
		if err != nil || held {
			return held, err
		}
	}
	return false, nil
}

// GroupHoldsRole reports whether a role is bound to group in org. Changing
// who belongs to such a group changes who holds the role: the API asks for
// roles:write on top of groups:write (ADR-0044).
func (s *Service) GroupHoldsRole(ctx context.Context, org, group uuid.UUID) (bool, error) {
	var held bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM role_bindings WHERE org_id = $1 AND group_id = $2)", org, group).Scan(&held)
	})
	return held, err
}

// Can reports whether user holds p in org.
func (s *Service) Can(ctx context.Context, org uuid.UUID, user iam.User, p Permission) (bool, error) {
	set, err := s.Permissions(ctx, org, user)
	return set.Has(p), err
}

// Binding grants a role in an organization to a user or a group.
type Binding struct {
	ID    uuid.UUID
	OrgID uuid.UUID
	Role  Role // empty for a custom role
	// CustomRoleID is the custom role bound, zero for a built-in one.
	CustomRoleID uuid.UUID
	UserID       uuid.UUID // zero for a group binding
	GroupID      uuid.UUID // zero for a user binding
}

// Bind grants role to a member (user) or a group of org. Exactly one of
// user and group must be set. by is the acting user, for the record.
func (s *Service) Bind(ctx context.Context, org uuid.UUID, role Role, user, group, by uuid.UUID) (Binding, error) {
	if !ValidRole(role) || (user == uuid.Nil) == (group == uuid.Nil) || org == uuid.Nil {
		return Binding{}, ErrInvalid
	}
	b := Binding{ID: uuid.Must(uuid.NewV7()), OrgID: org, Role: role, UserID: user, GroupID: group}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := refuseExternal(ctx, tx, org, user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO role_bindings (id, org_id, role, user_id, group_id, created_by)
			VALUES ($1, $2, $3, $4, $5, $6)`, b.ID, org, role, nilIfZero(user), nilIfZero(group), nilIfZero(by))
		if err != nil {
			return err
		}
		return recordBinding(ctx, tx, "bind", b)
	})
	return b, mapError(err)
}

// Unbind removes a binding. Removing the last direct org_admin binding of
// the system organization returns ErrLastAdmin: the installation would
// have no administrator left but the break-glass command.
func (s *Service) Unbind(ctx context.Context, org, id uuid.UUID) error {
	if org == uuid.Nil {
		return ErrNotFound
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// Serialize concurrent removals of system administrators.
		admins := 0
		if org == store.SystemOrgID {
			var err error
			if admins, err = iam.LockSystemAdmins(ctx, tx); err != nil {
				return err
			}
		}
		b := Binding{ID: id, OrgID: org}
		err := tx.QueryRow(ctx, `DELETE FROM role_bindings WHERE org_id = $1 AND id = $2
			RETURNING coalesce(role, ''), coalesce(custom_role_id, '00000000-0000-0000-0000-000000000000'),
				coalesce(user_id, '00000000-0000-0000-0000-000000000000'),
				coalesce(group_id, '00000000-0000-0000-0000-000000000000')`, org, id).Scan(&b.Role, &b.CustomRoleID, &b.UserID, &b.GroupID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if org != store.SystemOrgID {
			return recordBinding(ctx, tx, "unbind", b)
		}
		if err := iam.RequireSystemAdmin(ctx, tx, admins); err != nil {
			return err
		}
		return recordBinding(ctx, tx, "unbind", b)
	})
	return mapError(err)
}

// refuseExternal returns ErrExternal when user, a member bound a role
// directly, is external in org. It locks the membership until tx ends, so
// that the member cannot be marked external meanwhile. Group bindings are
// not refused: roles that would come through a group are ignored for an
// external member (Permissions).
func refuseExternal(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) error {
	if user == uuid.Nil {
		return nil
	}
	external, err := iam.LockMember(ctx, tx, org, user)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return ErrNotFound
	case err != nil:
		return err
	case external:
		return ErrExternal
	}
	return nil
}

// recordBinding records a role grant or revocation.
func recordBinding(ctx context.Context, tx pgx.Tx, action string, b Binding) error {
	extra := map[string]any{}
	target := map[string]string{"role_binding_id": b.ID.String()}
	if b.CustomRoleID != uuid.Nil {
		extra["custom_role_id"], target["custom_role_id"] = b.CustomRoleID.String(), b.CustomRoleID.String()
	} else {
		extra["role"] = string(b.Role)
	}
	if b.UserID != uuid.Nil {
		extra["user_id"], target["user_id"] = b.UserID.String(), b.UserID.String()
	} else {
		extra["group_id"], target["group_id"] = b.GroupID.String(), b.GroupID.String()
	}
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: b.OrgID, Outcome: audit.Success, Target: target,
		Data: audit.Change("role_binding", action, b.ID, extra),
	})
}

// Bindings lists the role bindings of org, in creation order.
func (s *Service) Bindings(ctx context.Context, org uuid.UUID) ([]Binding, error) {
	if org == uuid.Nil {
		return nil, ErrNotFound
	}
	var out []Binding
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, org_id, coalesce(role, ''), coalesce(custom_role_id, '00000000-0000-0000-0000-000000000000'),
				coalesce(user_id, '00000000-0000-0000-0000-000000000000'),
				coalesce(group_id, '00000000-0000-0000-0000-000000000000')
			FROM role_bindings WHERE org_id = $1 ORDER BY id`, org)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Binding, error) {
			var b Binding
			err := r.Scan(&b.ID, &b.OrgID, &b.Role, &b.CustomRoleID, &b.UserID, &b.GroupID)
			return b, err
		})
		return err
	})
	return out, mapError(err)
}

// NilIfZero is id, or nil for the zero UUID (a NULL column).
func NilIfZero(id uuid.UUID) *uuid.UUID { return nilIfZero(id) }

func nilIfZero(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// MapError maps database errors to this package's.
func MapError(err error) error { return mapError(err) }

func mapError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return ErrConflict
		case "23503": // subject not a member / group of another organization
			return ErrNotFound
		case "23514", "22P02":
			return ErrInvalid
		}
	}
	return err
}
