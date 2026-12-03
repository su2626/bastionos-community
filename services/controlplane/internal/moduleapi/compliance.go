// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package moduleapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

/*
 * Compliance Center (ADR-0079): what an access recertification reviews
 * (who holds a role, belongs to a group or is named by an access policy),
 * revoking what a reviewer did not keep, and the facts an evidence pack
 * records. The module decides nothing here: the core lists and revokes,
 * as members whose rights it checks again at each call.
 */

// Unbinder removes a role binding (authz.Service).
type Unbinder interface {
	Unbind(ctx context.Context, org, id uuid.UUID) error
}

// Kinds of entitlements a recertification reviews.
const (
	EntitlementRole   = "role"
	EntitlementGroup  = "group"
	EntitlementPolicy = "policy"
)

// MaxEntitlements is the most entitlements one page lists.
const MaxEntitlements = 500

// EntitlementQuery is the body of POST entitlements: one kind, optionally
// only some groups or policies, a page at a time after the cursor.
type EntitlementQuery struct {
	Kind    string      `json:"kind"`
	Targets []uuid.UUID `json:"target_ids,omitempty"`
	After   string      `json:"after,omitempty"`
	Limit   int         `json:"limit,omitempty"`
}

// Entitlement is one access a member holds directly. For a role, the
// target is the role binding and its name the role's; for a group, the
// group and how the member came in (manual, directory, sso); for a
// policy, an allow policy no module manages.
type Entitlement struct {
	Kind        string    `json:"kind"`
	User        uuid.UUID `json:"user_id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	UserStatus  string    `json:"user_status"`
	Target      uuid.UUID `json:"target_id"`
	TargetName  string    `json:"target_name"`
	Source      string    `json:"source,omitempty"`
	Since       time.Time `json:"since"`
}

// EntitlementPage is a page of entitlements; Next is empty on the last.
type EntitlementPage struct {
	Items []Entitlement `json:"items"`
	Next  string        `json:"next,omitempty"`
}

// cursor is "<user>/<target>/<source>", the order of the listing.
func parseCursor(s string) (uuid.UUID, uuid.UUID, string, bool) {
	if s == "" {
		return uuid.Nil, uuid.Nil, "", true
	}
	parts := strings.Split(s, "/")
	if len(parts) != 3 || len(parts[2]) > 16 {
		return uuid.Nil, uuid.Nil, "", false
	}
	u, err1 := uuid.Parse(parts[0])
	t, err2 := uuid.Parse(parts[1])
	return u, t, parts[2], err1 == nil && err2 == nil
}

const entitlementQueries = `
WITH e AS (
  SELECT 'role' AS kind, rb.user_id, rb.id AS target_id, coalesce(rb.role, cr.name, '') AS target_name, '' AS source, rb.created_at AS since
    FROM role_bindings rb LEFT JOIN custom_roles cr ON cr.org_id = rb.org_id AND cr.id = rb.custom_role_id
    WHERE rb.org_id = $1 AND rb.user_id IS NOT NULL AND $2 = 'role'
  UNION ALL
  SELECT 'group', gm.user_id, gm.group_id, g.name, gm.source, gm.created_at
    FROM group_members gm JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id
    WHERE gm.org_id = $1 AND $2 = 'group' AND (cardinality($3::uuid[]) = 0 OR gm.group_id = ANY($3))
  UNION ALL
  SELECT 'policy', s.user_id, p.id, p.name, '', p.created_at
    FROM access_policy_subjects s JOIN access_policies p ON p.org_id = s.org_id AND p.id = s.policy_id
    WHERE s.org_id = $1 AND s.user_id IS NOT NULL AND p.effect = 'allow' AND p.managed_by IS NULL AND $2 = 'policy'
      AND (cardinality($3::uuid[]) = 0 OR p.id = ANY($3))
)
SELECT e.kind, e.user_id, u.username, u.display_name, u.status, e.target_id, e.target_name, e.source, e.since
  FROM e JOIN users u ON u.id = e.user_id
  WHERE (e.user_id, e.target_id, e.source) > ($4, $5, $6)
  ORDER BY e.user_id, e.target_id, e.source
  LIMIT $7`

// entitled refuses when the license no longer entitles the module: once
// it ends, Compliance Center keeps what it has (read-only) and gathers
// nothing new.
func (h *Handler) entitled(w http.ResponseWriter, r *http.Request, c call) bool {
	ok, err := h.License.Entitled(r.Context(), c.module)
	if err != nil {
		h.internal(w, r, err)
		return false
	}
	if !ok {
		fail(w, http.StatusForbidden, "MODULE_NOT_ENTITLED")
	}
	return ok
}

func (h *Handler) entitlements(w http.ResponseWriter, r *http.Request, c call) {
	var in EntitlementQuery
	if !decode(w, r, &in) {
		return
	}
	user, target, source, ok := parseCursor(in.After)
	if in.Limit == 0 {
		in.Limit = MaxEntitlements
	}
	if !ok || in.Limit < 1 || in.Limit > MaxEntitlements || len(in.Targets) > 100 ||
		(in.Kind != EntitlementRole && in.Kind != EntitlementGroup && in.Kind != EntitlementPolicy) ||
		(in.Kind == EntitlementRole && len(in.Targets) > 0) {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if !h.entitled(w, r, c) {
		return
	}
	targets := in.Targets
	if targets == nil {
		targets = []uuid.UUID{}
	}
	var page EntitlementPage
	err := h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), entitlementQueries, c.org, in.Kind, targets, user, target, source, in.Limit+1)
		if err != nil {
			return err
		}
		page.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Entitlement, error) {
			var e Entitlement
			err := row.Scan(&e.Kind, &e.User, &e.Username, &e.DisplayName, &e.UserStatus, &e.Target, &e.TargetName, &e.Source, &e.Since)
			return e, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if len(page.Items) > in.Limit {
		page.Items = page.Items[:in.Limit]
		last := page.Items[len(page.Items)-1]
		page.Next = last.User.String() + "/" + last.Target.String() + "/" + last.Source
	}
	if page.Items == nil {
		page.Items = []Entitlement{}
	}
	write(w, http.StatusOK, page)
}

// Revocation is the body of POST entitlements/revoke: take an
// entitlement away because a reviewer did not keep it, or because the
// campaign ended without a decision and its owner chose to revoke then.
type Revocation struct {
	Kind   string    `json:"kind"`
	User   uuid.UUID `json:"user_id"`
	Target uuid.UUID `json:"target_id"`
	Source string    `json:"source,omitempty"`
	// Owner is the member who launched the campaign: they must still be
	// allowed to manage compliance and to change what is revoked.
	Owner uuid.UUID `json:"owner_id"`
	// Reviewer is the actor recorded; the owner when no one decided.
	// Revoking only takes access away: the module, not the core, keeps
	// members from keeping their own.
	Reviewer uuid.UUID `json:"reviewer_id"`
}

// Revoked tells what a revocation did: revoked, absent (already gone) or
// manual (a membership from a directory or an identity provider, to
// remove there, since the next sync would bring it back).
type Revoked struct {
	Outcome string `json:"outcome"`
}

// writePermission is what the owner needs to revoke each kind.
var writePermission = map[string]authz.Permission{
	EntitlementRole:   authz.RolesWrite,
	EntitlementGroup:  authz.GroupsWrite,
	EntitlementPolicy: authz.PoliciesWrite,
}

// member returns a user who belongs to the organization, or false.
func (h *Handler) member(ctx context.Context, org, id uuid.UUID) (iam.User, bool, error) {
	if id == uuid.Nil {
		return iam.User{}, false, nil
	}
	var in bool
	err := h.DB.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2)", org, id).Scan(&in)
	})
	if err != nil || !in {
		return iam.User{}, false, err
	}
	u, err := iam.New(h.DB).GetUser(ctx, id)
	if errors.Is(err, iam.ErrNotFound) {
		return iam.User{}, false, nil
	}
	return u, err == nil, err
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request, c call) {
	var in Revocation
	if !decode(w, r, &in) {
		return
	}
	need, ok := writePermission[in.Kind]
	if !ok || in.User == uuid.Nil || in.Target == uuid.Nil || len(in.Source) > 16 {
		fail(w, http.StatusBadRequest, "BAD_REQUEST")
		return
	}
	if h.Authz == nil || h.Roles == nil || h.Access == nil {
		fail(w, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	ctx := r.Context()
	// Revoking only takes access away, yet it changes the organization:
	// only while the license entitles the module. A freeze does not stop
	// it, as it does not stop revoking a grant.
	if !h.entitled(w, r, c) {
		return
	}
	owner, ok, err := h.member(ctx, c.org, in.Owner)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if ok {
		perms, err := h.Authz.Permissions(ctx, c.org, owner)
		if err != nil {
			h.internal(w, r, err)
			return
		}
		ok = perms.Has(authz.ComplianceManage) && perms.Has(need)
	}
	if !ok {
		fail(w, http.StatusForbidden, "OWNER_NOT_ALLOWED")
		return
	}
	reviewer, ok, err := h.member(ctx, c.org, in.Reviewer)
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, "REVIEWER_NOT_ALLOWED")
		return
	}
	ctx = audit.WithActor(ctx, audit.UserActor(reviewer.ID, reviewer.Username))
	outcome := "revoked"
	switch in.Kind {
	case EntitlementRole:
		var bound uuid.UUID
		err = h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT coalesce(user_id, '00000000-0000-0000-0000-000000000000') FROM role_bindings WHERE org_id = $1 AND id = $2",
				c.org, in.Target).Scan(&bound)
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows) || (err == nil && bound != in.User):
			outcome, err = "absent", nil
		case err == nil:
			err = h.Roles.Unbind(ctx, c.org, in.Target)
			if errors.Is(err, authz.ErrNotFound) {
				outcome, err = "absent", nil
			}
		}
	case EntitlementGroup:
		if in.Source != "manual" {
			outcome = "manual"
			break
		}
		err = iam.New(h.DB).RemoveGroupMember(ctx, c.org, in.Target, in.User, "manual")
		if errors.Is(err, iam.ErrNotFound) {
			outcome, err = "absent", nil
		}
	case EntitlementPolicy:
		err = h.Access.RemoveUser(ctx, c.org, in.Target, in.User)
		if errors.Is(err, iam.ErrNotFound) {
			outcome, err = "absent", nil
		}
	}
	switch {
	case errors.Is(err, authz.ErrLastAdmin):
		fail(w, http.StatusConflict, "LAST_ADMIN")
	case errors.Is(err, access.ErrManaged):
		fail(w, http.StatusConflict, "MANAGED")
	case err != nil:
		h.internal(w, r, err)
	default:
		write(w, http.StatusOK, Revoked{Outcome: outcome})
	}
}

// Evidence is what an evidence pack records of an organization at one
// instant: counts, and the exceptions an auditor asks about first.
type Evidence struct {
	OrgID       uuid.UUID `json:"org_id"`
	OrgSlug     string    `json:"org_slug"`
	OrgName     string    `json:"org_name"`
	GeneratedAt time.Time `json:"generated_at"`
	Members     struct {
		Total int `json:"total"`
		// Active members can sign in; external ones come through the relay.
		Active   int `json:"active"`
		External int `json:"external"`
		// MFA: a confirmed TOTP or a security key; SSO members prove it
		// to their identity provider and are counted apart.
		WithMFA    int `json:"with_mfa"`
		SSO        int `json:"sso"`
		WithoutMFA int `json:"without_mfa"`
	} `json:"members"`
	Administrators struct {
		Total      int `json:"total"`
		WithoutMFA int `json:"without_mfa"`
	} `json:"administrators"`
	Roles  []RoleCount `json:"roles"`
	Groups struct {
		Total       int `json:"total"`
		Memberships int `json:"memberships"`
		Synced      int `json:"synced"`
	} `json:"groups"`
	Policies struct {
		Total  int `json:"total"`
		Active int `json:"active"`
		Deny   int `json:"deny"`
		// Grants made by a module, still running.
		Temporary int `json:"temporary"`
		// Active allow policies without an end date.
		WithoutEnd  int `json:"without_end"`
		DirectUsers int `json:"direct_users"`
	} `json:"policies"`
	Assets struct {
		Total  int `json:"total"`
		Active int `json:"active"`
	} `json:"assets"`
	Accounts struct {
		Total      int `json:"total"`
		Privileged int `json:"privileged"`
		WithSecret int `json:"with_secret"`
		// Passwords rotated in the last 90 days.
		Rotated90 int `json:"rotated_90_days"`
	} `json:"accounts"`
	Connections struct {
		Last30   int `json:"last_30_days"`
		Recorded int `json:"recorded_last_30_days"`
	} `json:"connections"`
	Audit struct {
		// The last signed checkpoint of the chain (ADR-0054).
		LastCheckpointAt  *time.Time `json:"last_checkpoint_at,omitempty"`
		LastCheckpointSeq int64      `json:"last_checkpoint_seq,omitempty"`
		Checkpoints30     int        `json:"checkpoints_last_30_days"`
	} `json:"audit"`
	Freezes90        int `json:"freezes_last_90_days"`
	CommandReviews30 int `json:"command_reviews_last_30_days"`
}

// RoleCount is how many members and groups hold a role directly.
type RoleCount struct {
	Role   string `json:"role"`
	Users  int    `json:"users"`
	Groups int    `json:"groups"`
}

// mfaColumns tells, for u, whether it proves a second factor here or at
// its identity provider.
const mfaColumns = `(EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)
	OR EXISTS (SELECT 1 FROM user_webauthn_credentials k WHERE k.user_id = u.id)) AS mfa,
	EXISTS (SELECT 1 FROM sso_identities i WHERE i.org_id = m.org_id AND i.user_id = u.id) AS sso`

func (h *Handler) evidence(w http.ResponseWriter, r *http.Request, c call) {
	if !h.entitled(w, r, c) {
		return
	}
	ctx := r.Context()
	now := h.now().UTC()
	var e Evidence
	e.OrgID, e.GeneratedAt = c.org, now
	err := h.DB.InOrg(ctx, c.org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT slug, display_name FROM organizations WHERE id = $1", c.org).Scan(&e.OrgSlug, &e.OrgName); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE u.status = 'active'), count(*) FILTER (WHERE m.external),
				count(*) FILTER (WHERE mfa), count(*) FILTER (WHERE sso AND NOT mfa), count(*) FILTER (WHERE u.status = 'active' AND NOT mfa AND NOT sso)
			FROM org_members m JOIN users u ON u.id = m.user_id, LATERAL (SELECT `+mfaColumns+`) f
			WHERE m.org_id = $1`, c.org).
			Scan(&e.Members.Total, &e.Members.Active, &e.Members.External, &e.Members.WithMFA, &e.Members.SSO, &e.Members.WithoutMFA); err != nil {
			return err
		}
		// Administrators: active members bound org_admin, directly or
		// through an active group.
		if err := tx.QueryRow(ctx, `WITH a AS (
				SELECT DISTINCT coalesce(rb.user_id, gm.user_id) AS user_id FROM role_bindings rb
				LEFT JOIN groups g ON g.org_id = rb.org_id AND g.id = rb.group_id AND g.status = 'active'
				LEFT JOIN group_members gm ON gm.org_id = g.org_id AND gm.group_id = g.id
				WHERE rb.org_id = $1 AND rb.role = 'org_admin')
			SELECT count(*), count(*) FILTER (WHERE NOT mfa AND NOT sso)
			FROM a JOIN org_members m ON m.org_id = $1 AND m.user_id = a.user_id JOIN users u ON u.id = a.user_id,
				LATERAL (SELECT `+mfaColumns+`) f
			WHERE u.status = 'active' AND NOT m.external`, c.org).Scan(&e.Administrators.Total, &e.Administrators.WithoutMFA); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT coalesce(rb.role, 'custom:' || cr.name), count(rb.user_id), count(rb.group_id)
			FROM role_bindings rb LEFT JOIN custom_roles cr ON cr.org_id = rb.org_id AND cr.id = rb.custom_role_id
			WHERE rb.org_id = $1 GROUP BY 1 ORDER BY 1`, c.org)
		if err != nil {
			return err
		}
		if e.Roles, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RoleCount, error) {
			var rc RoleCount
			err := row.Scan(&rc.Role, &rc.Users, &rc.Groups)
			return rc, err
		}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM groups WHERE org_id = $1),
				(SELECT count(*) FROM group_members WHERE org_id = $1),
				(SELECT count(*) FROM group_members WHERE org_id = $1 AND source <> 'manual')`, c.org).
			Scan(&e.Groups.Total, &e.Groups.Memberships, &e.Groups.Synced); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'active'), count(*) FILTER (WHERE effect = 'deny'),
				count(*) FILTER (WHERE managed_by IS NOT NULL AND status = 'active' AND (valid_until IS NULL OR valid_until > $2)),
				count(*) FILTER (WHERE managed_by IS NULL AND effect = 'allow' AND status = 'active' AND valid_until IS NULL),
				(SELECT count(*) FROM access_policy_subjects s JOIN access_policies q ON q.org_id = s.org_id AND q.id = s.policy_id
					WHERE s.org_id = $1 AND s.user_id IS NOT NULL AND q.managed_by IS NULL AND q.effect = 'allow')
			FROM access_policies WHERE org_id = $1`, c.org, now).
			Scan(&e.Policies.Total, &e.Policies.Active, &e.Policies.Deny, &e.Policies.Temporary, &e.Policies.WithoutEnd, &e.Policies.DirectUsers); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'active') FROM assets WHERE org_id = $1`, c.org).
			Scan(&e.Assets.Total, &e.Assets.Active); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE privileged), count(*) FILTER (WHERE secret_ref IS NOT NULL),
				count(*) FILTER (WHERE EXISTS (SELECT 1 FROM account_rotations r WHERE r.org_id = a.org_id AND r.account_id = a.id
					AND r.status = 'succeeded' AND r.ended_at >= $2))
			FROM accounts a WHERE org_id = $1`, c.org, now.AddDate(0, 0, -90)).
			Scan(&e.Accounts.Total, &e.Accounts.Privileged, &e.Accounts.WithSecret, &e.Accounts.Rotated90); err != nil {
			return err
		}
		since30 := now.AddDate(0, 0, -30)
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM recordings r WHERE r.org_id = c.org_id AND r.connection_id = c.id))
			FROM connections c WHERE org_id = $1 AND started_at >= $2`, c.org, since30).Scan(&e.Connections.Last30, &e.Connections.Recorded); err != nil {
			return err
		}
		var at *time.Time
		var seq *int64
		if err := tx.QueryRow(ctx, `SELECT max(signed_at), max(seq), count(*) FILTER (WHERE signed_at >= $2) FROM audit_checkpoints WHERE org_id = $1`,
			c.org, since30).Scan(&at, &seq, &e.Audit.Checkpoints30); err != nil {
			return err
		}
		e.Audit.LastCheckpointAt = at
		if seq != nil {
			e.Audit.LastCheckpointSeq = *seq
		}
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM panic_freezes WHERE org_id = $1 AND created_at >= $2),
				(SELECT count(*) FROM command_reviews WHERE org_id = $1 AND created_at >= $3)`, c.org, now.AddDate(0, 0, -90), since30).
			Scan(&e.Freezes90, &e.CommandReviews30)
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if e.Roles == nil {
		e.Roles = []RoleCount{}
	}
	write(w, http.StatusOK, e)
}

// EvidenceMember is one member as an evidence pack lists it.
type EvidenceMember struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Status      string    `json:"status"`
	External    bool      `json:"external"`
	// Source: local, directory or sso.
	Source string `json:"source"`
	MFA    bool   `json:"mfa"`
	// Roles held directly, and the groups the member belongs to.
	Roles  []string `json:"roles"`
	Groups int      `json:"groups"`
	// The member's last connection through a gateway.
	LastConnectionAt *time.Time `json:"last_connection_at,omitempty"`
	MemberSince      time.Time  `json:"member_since"`
}

// EvidenceMemberPage is a page of members; Next is empty on the last.
type EvidenceMemberPage struct {
	Items []EvidenceMember `json:"items"`
	Next  string           `json:"next,omitempty"`
}

func (h *Handler) evidenceMembers(w http.ResponseWriter, r *http.Request, c call) {
	after := uuid.Nil
	if s := r.URL.Query().Get("after"); s != "" {
		var err error
		if after, err = uuid.Parse(s); err != nil {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
	}
	limit := MaxEntitlements
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > MaxEntitlements {
			fail(w, http.StatusBadRequest, "BAD_REQUEST")
			return
		}
		limit = n
	}
	if !h.entitled(w, r, c) {
		return
	}
	var page EvidenceMemberPage
	err := h.DB.InOrg(r.Context(), c.org, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT u.id, u.username, u.display_name, u.status, m.external,
				CASE WHEN sso THEN 'sso' WHEN EXISTS (SELECT 1 FROM directory_users d WHERE d.org_id = m.org_id AND d.user_id = u.id AND d.released_at IS NULL) THEN 'directory' ELSE 'local' END,
				mfa,
				coalesce((SELECT array_agg(coalesce(rb.role, 'custom:' || cr.name) ORDER BY 1) FROM role_bindings rb
					LEFT JOIN custom_roles cr ON cr.org_id = rb.org_id AND cr.id = rb.custom_role_id
					WHERE rb.org_id = m.org_id AND rb.user_id = u.id), '{}'),
				(SELECT count(DISTINCT gm.group_id) FROM group_members gm WHERE gm.org_id = m.org_id AND gm.user_id = u.id),
				(SELECT max(c.started_at) FROM connections c WHERE c.org_id = m.org_id AND c.user_id = u.id),
				m.created_at
			FROM org_members m JOIN users u ON u.id = m.user_id, LATERAL (SELECT `+mfaColumns+`) f
			WHERE m.org_id = $1 AND u.id > $2 ORDER BY u.id LIMIT $3`, c.org, after, limit+1)
		if err != nil {
			return err
		}
		page.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (EvidenceMember, error) {
			var m EvidenceMember
			err := row.Scan(&m.ID, &m.Username, &m.DisplayName, &m.Status, &m.External, &m.Source, &m.MFA, &m.Roles, &m.Groups, &m.LastConnectionAt, &m.MemberSince)
			return m, err
		})
		return err
	})
	if err != nil {
		h.internal(w, r, err)
		return
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.Next = page.Items[limit-1].ID.String()
	}
	if page.Items == nil {
		page.Items = []EvidenceMember{}
	}
	write(w, http.StatusOK, page)
}
