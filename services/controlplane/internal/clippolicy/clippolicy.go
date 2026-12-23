// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package clippolicy holds the clipboard policies of an organization
// (ADR-0160, docs/features/CLIPBOARD-POLICIES.md): who may copy text from
// a remote desktop (copy) or paste into one (paste), and how much, per
// user, asset and account.
//
// Policies are tried by priority (lowest first), then name. For each
// operation, the first active policy that applies and names the operation
// allows or refuses it, within its limits. An operation that no policy
// names follows the actions of the access, as before: copy needs download,
// paste needs upload.
//
// Every function runs in a transaction scoped to one organization
// (store.DB.InOrg). Callers are responsible for the administrative
// permission; this package enforces the data invariants and records an
// audit event in the same transaction as each change. Errors are those of
// package iam (ErrNotFound, ErrConflict, ErrInvalid).
package clippolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Operations and actions.
const (
	OpCopy      = "copy"  // from the desktop to the user
	OpPaste     = "paste" // from the user to the desktop
	ActionAllow = "allow"
	ActionDeny  = "deny"
)

// Ops lists the operations in canonical order.
var Ops = []string{OpCopy, OpPaste}

// Limits, matching the API contract and the database. A limit of 0 is the
// installation's: MaxChars of text, MaxBytes per file.
const (
	MaxSubjects = 100
	MaxTargets  = 100
	MinPriority = 1
	MaxPriority = 1000
	MaxChars    = 256 << 10
	MaxBytes    = 256 << 20
)

// ErrUnknownReference is returned when a subject or target is not a
// member, group, node, asset or account of the organization.
var ErrUnknownReference = fmt.Errorf("%w: unknown subject or target", iam.ErrInvalid)

// Policy is a clipboard policy.
type Policy struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	Priority    int
	// Users and Groups it applies to; Everyone when it names none and has
	// no user filter.
	Users, Groups []uuid.UUID
	Everyone      bool
	UserFilter    access.Filter
	// Nodes, Assets and Accounts it applies to; none (and no filter) for
	// every account. AccountNames keeps only accounts of these usernames.
	Nodes, Assets, Accounts []uuid.UUID
	AssetFilter             access.Filter
	AccountNames            []string
	// Operations it decides, and how.
	Operations []string
	Action     string
	// Limits of an allow; 0 is the installation's.
	CopyMaxChars, PasteMaxChars      int
	DownloadMaxBytes, UploadMaxBytes int64
	Version                          int
	CreatedAt, UpdatedAt             time.Time
}

// Input is a policy as written by an administrator. An empty Status keeps
// the current one (active for a new policy).
type Input struct {
	Name, Description, Status        string
	Priority                         int
	Users, Groups                    []uuid.UUID
	UserFilter                       access.Filter
	Nodes, Assets, Accounts          []uuid.UUID
	AssetFilter                      access.Filter
	AccountNames                     []string
	Operations                       []string
	Action                           string
	CopyMaxChars, PasteMaxChars      int
	DownloadMaxBytes, UploadMaxBytes int64
}

func validName(s string) bool {
	if s == "" || len([]rune(s)) > 128 || s != strings.TrimSpace(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

func sorted(ids []uuid.UUID) ([]uuid.UUID, bool) {
	out := slices.Clone(ids)
	if out == nil {
		out = []uuid.UUID{}
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	for i, id := range out {
		if id == uuid.Nil || (i > 0 && out[i-1] == id) {
			return nil, false
		}
	}
	return out, true
}

// normalize checks in and returns the policy it describes in canonical
// form.
func (in Input) normalize() (Policy, error) {
	p := Policy{
		Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Status: in.Status,
		Priority: in.Priority, Action: in.Action,
		CopyMaxChars: in.CopyMaxChars, PasteMaxChars: in.PasteMaxChars,
		DownloadMaxBytes: in.DownloadMaxBytes, UploadMaxBytes: in.UploadMaxBytes,
	}
	var ok [5]bool
	p.Users, ok[0] = sorted(in.Users)
	p.Groups, ok[1] = sorted(in.Groups)
	p.Nodes, ok[2] = sorted(in.Nodes)
	p.Assets, ok[3] = sorted(in.Assets)
	p.Accounts, ok[4] = sorted(in.Accounts)
	if slices.Contains(ok[:], false) {
		return Policy{}, iam.ErrInvalid
	}
	var err error
	if p.UserFilter, err = access.NormalizeFilter(in.UserFilter, access.UserAttrs); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	if p.AssetFilter, err = access.NormalizeFilter(in.AssetFilter, access.AssetAttrs); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	if p.AccountNames, err = access.NormalizeAccountNames(in.AccountNames); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	p.Operations = []string{}
	for _, op := range Ops {
		if slices.Contains(in.Operations, op) {
			p.Operations = append(p.Operations, op)
		}
	}
	subjects, targets := len(p.Users)+len(p.Groups), len(p.Nodes)+len(p.Assets)+len(p.Accounts)
	p.Everyone = subjects == 0 && len(p.UserFilter) == 0
	switch {
	case !validName(p.Name), len([]rune(p.Description)) > 1000,
		p.Status != "" && p.Status != iam.StatusActive && p.Status != iam.StatusDisabled,
		p.Priority < MinPriority, p.Priority > MaxPriority,
		subjects > MaxSubjects, targets > MaxTargets,
		subjects > 0 && len(p.UserFilter) > 0, targets > 0 && len(p.AssetFilter) > 0,
		len(p.Operations) == 0, len(p.Operations) != len(in.Operations),
		p.Action != ActionAllow && p.Action != ActionDeny,
		p.CopyMaxChars < 0, p.CopyMaxChars > MaxChars, p.PasteMaxChars < 0, p.PasteMaxChars > MaxChars,
		p.DownloadMaxBytes < 0, p.DownloadMaxBytes > MaxBytes, p.UploadMaxBytes < 0, p.UploadMaxBytes > MaxBytes:
		return Policy{}, iam.ErrInvalid
	}
	if p.Action == ActionDeny {
		// A refusal has no limits.
		p.CopyMaxChars, p.PasteMaxChars, p.DownloadMaxBytes, p.UploadMaxBytes = 0, 0, 0, 0
	}
	return p, nil
}

// Check validates in as Create and Replace do, without the references.
func Check(in Input) error {
	_, err := in.normalize()
	return err
}

// mapError converts PostgreSQL errors into repository errors, never quoting
// database messages, which can contain submitted values.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return iam.ErrConflict
		case "23503":
			return ErrUnknownReference
		case "23514", "22001", "22P02":
			return iam.ErrInvalid
		}
		return fmt.Errorf("database error %s", pg.Code)
	}
	return err
}

// Store is the clipboard policy repository.
type Store struct{ db *store.DB }

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db} }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return iam.ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
}

const columns = `p.id, p.org_id, p.name, p.description, p.status, p.priority, p.everyone, p.user_filter, p.asset_filter,
	p.account_names, p.operations, p.action, p.copy_max_chars, p.paste_max_chars, p.download_max_bytes, p.upload_max_bytes,
	p.version, p.created_at, p.updated_at,
	coalesce((SELECT array_agg(s.user_id ORDER BY s.user_id) FROM clipboard_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.user_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(s.group_id ORDER BY s.group_id) FROM clipboard_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.group_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.node_id ORDER BY t.node_id) FROM clipboard_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.node_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.asset_id ORDER BY t.asset_id) FROM clipboard_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.asset_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.account_id ORDER BY t.account_id) FROM clipboard_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.account_id IS NOT NULL), '{}')`

// order is the order policies are tried in, and listed in.
const order = "p.priority, lower(p.name), p.id"

func scan(row pgx.CollectableRow) (Policy, error) {
	var p Policy
	var uf, af []byte
	if err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.Description, &p.Status, &p.Priority, &p.Everyone, &uf, &af,
		&p.AccountNames, &p.Operations, &p.Action, &p.CopyMaxChars, &p.PasteMaxChars, &p.DownloadMaxBytes, &p.UploadMaxBytes,
		&p.Version, &p.CreatedAt, &p.UpdatedAt, &p.Users, &p.Groups, &p.Nodes, &p.Assets, &p.Accounts); err != nil {
		return Policy{}, err
	}
	var err error
	if p.UserFilter, err = access.DecodeFilter(uf); err != nil {
		return Policy{}, err
	}
	p.AssetFilter, err = access.DecodeFilter(af)
	return p, err
}

func get(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Policy, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM clipboard_policies p WHERE p.org_id = $1 AND p.id = $2", org, id)
	if err != nil {
		return Policy{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scan)
}

// checkReferences returns ErrUnknownReference unless every subject and
// target belongs to org.
func checkReferences(ctx context.Context, tx pgx.Tx, org uuid.UUID, p Policy) error {
	for _, c := range []struct {
		query string
		ids   []uuid.UUID
	}{
		{"SELECT count(*) FROM org_members WHERE org_id = $1 AND user_id = ANY($2)", p.Users},
		{"SELECT count(*) FROM groups WHERE org_id = $1 AND id = ANY($2)", p.Groups},
		{"SELECT count(*) FROM nodes WHERE org_id = $1 AND id = ANY($2)", p.Nodes},
		{"SELECT count(*) FROM assets WHERE org_id = $1 AND id = ANY($2)", p.Assets},
		{"SELECT count(*) FROM accounts WHERE org_id = $1 AND id = ANY($2)", p.Accounts},
	} {
		if len(c.ids) == 0 {
			continue
		}
		var n int
		if err := tx.QueryRow(ctx, c.query, org, c.ids).Scan(&n); err != nil {
			return err
		}
		if n != len(c.ids) {
			return ErrUnknownReference
		}
	}
	return nil
}

func writeMembers(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, p Policy) error {
	if _, err := tx.Exec(ctx, "DELETE FROM clipboard_policy_subjects WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM clipboard_policy_targets WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	for _, col := range []struct {
		table, column string
		ids           []uuid.UUID
	}{
		{"clipboard_policy_subjects", "user_id", p.Users},
		{"clipboard_policy_subjects", "group_id", p.Groups},
		{"clipboard_policy_targets", "node_id", p.Nodes},
		{"clipboard_policy_targets", "asset_id", p.Assets},
		{"clipboard_policy_targets", "account_id", p.Accounts},
	} {
		if len(col.ids) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, "INSERT INTO "+col.table+" (org_id, policy_id, "+col.column+") SELECT $1, $2, unnest($3::uuid[])",
			org, id, col.ids); err != nil {
			return err
		}
	}
	return nil
}

func changed(ctx context.Context, tx pgx.Tx, org uuid.UUID, action string, p Policy) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
		Target: map[string]string{"clipboard_policy_id": p.ID.String()},
		Data: audit.Change("clipboard_policy", action, p.ID, map[string]any{
			"name": p.Name, "status": p.Status, "priority": p.Priority, "operations": p.Operations, "policy_action": p.Action,
			"copy_max_chars": p.CopyMaxChars, "paste_max_chars": p.PasteMaxChars,
			"download_max_bytes": p.DownloadMaxBytes, "upload_max_bytes": p.UploadMaxBytes, "version": p.Version,
			"subjects": len(p.Users) + len(p.Groups), "targets": len(p.Nodes) + len(p.Assets) + len(p.Accounts),
			"user_filter": len(p.UserFilter), "asset_filter": len(p.AssetFilter), "account_names": len(p.AccountNames)}),
	})
}

func filters(p Policy) (users, assets []byte, err error) {
	if users, err = access.EncodeFilter(p.UserFilter); err != nil {
		return nil, nil, err
	}
	assets, err = access.EncodeFilter(p.AssetFilter)
	return users, assets, err
}

// CreateTx creates a policy in tx, a transaction scoped to org.
func CreateTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, in Input) (Policy, error) {
	p, err := in.normalize()
	if err != nil {
		return Policy{}, err
	}
	if p.Status == "" {
		p.Status = iam.StatusActive
	}
	if err := checkReferences(ctx, tx, org, p); err != nil {
		return Policy{}, mapError(err)
	}
	uf, af, err := filters(p)
	if err != nil {
		return Policy{}, err
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO clipboard_policies (id, org_id, name, description, status, priority, everyone, user_filter,
			asset_filter, account_names, operations, action, copy_max_chars, paste_max_chars, download_max_bytes, upload_max_bytes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		id, org, p.Name, p.Description, p.Status, p.Priority, p.Everyone, uf, af, p.AccountNames, p.Operations, p.Action,
		p.CopyMaxChars, p.PasteMaxChars, p.DownloadMaxBytes, p.UploadMaxBytes); err != nil {
		return Policy{}, mapError(err)
	}
	if err := writeMembers(ctx, tx, org, id, p); err != nil {
		return Policy{}, mapError(err)
	}
	if p, err = get(ctx, tx, org, id); err != nil {
		return Policy{}, mapError(err)
	}
	return p, changed(ctx, tx, org, "create", p)
}

// Get returns one policy of org.
func (s *Store) Get(ctx context.Context, org, id uuid.UUID) (Policy, error) {
	var p Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		p, err = get(ctx, tx, org, id)
		return err
	})
	return p, err
}

// List returns one page of the policies of org in the order they are
// tried, those whose name contains q (regardless of case) when q is not
// empty.
func (s *Store) List(ctx context.Context, org uuid.UUID, q string, page iam.Page) ([]Policy, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var out []Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		after := "true"
		args := []any{org, limit + 1, q}
		if page.After != uuid.Nil {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM clipboard_policies WHERE org_id = $1 AND id = $2)", org, page.After).
				Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return iam.ErrInvalid // the policy the page ended with was deleted
			}
			after = `(p.priority, lower(p.name), p.id) > (SELECT c.priority, lower(c.name), c.id FROM clipboard_policies c
				WHERE c.org_id = $1 AND c.id = $4)`
			args = append(args, page.After)
		}
		rows, err := tx.Query(ctx, "SELECT "+columns+` FROM clipboard_policies p
			WHERE p.org_id = $1 AND ($3 = '' OR strpos(lower(p.name), lower($3)) > 0) AND `+after+`
			ORDER BY `+order+" LIMIT $2", args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scan)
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

// Replace replaces a policy, subjects and targets included, and raises its
// version. An empty Status keeps the current one.
func (s *Store) Replace(ctx context.Context, org, id uuid.UUID, in Input) (Policy, error) {
	p, err := in.normalize()
	if err != nil {
		return Policy{}, err
	}
	var out Policy
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM clipboard_policies WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&status); err != nil {
			return err
		}
		if p.Status == "" {
			p.Status = status
		}
		if err := checkReferences(ctx, tx, org, p); err != nil {
			return err
		}
		uf, af, err := filters(p)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE clipboard_policies SET name = $3, description = $4, status = $5, priority = $6, everyone = $7,
				user_filter = $8, asset_filter = $9, account_names = $10, operations = $11, action = $12, copy_max_chars = $13,
				paste_max_chars = $14, download_max_bytes = $15, upload_max_bytes = $16, version = version + 1, updated_at = $17
			WHERE org_id = $1 AND id = $2`,
			org, id, p.Name, p.Description, p.Status, p.Priority, p.Everyone, uf, af, p.AccountNames, p.Operations, p.Action,
			p.CopyMaxChars, p.PasteMaxChars, p.DownloadMaxBytes, p.UploadMaxBytes, time.Now().UTC()); err != nil {
			return err
		}
		if err := writeMembers(ctx, tx, org, id, p); err != nil {
			return err
		}
		if out, err = get(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "update", out)
	})
	return out, err
}

// Delete deletes a policy. Connections already open keep what it decided
// until they end.
func (s *Store) Delete(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		p, err := get(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM clipboard_policies WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "delete", p)
	})
}

// Op is what the policies decide for one operation of a connection.
type Op struct {
	// Decided: a policy named the operation; otherwise it follows the
	// actions of the access.
	Decided bool
	Allowed bool
	// MaxChars and MaxBytes are the limits of an allow, 0 for the
	// installation's.
	MaxChars int
	MaxBytes int64
	// Policy is the policy that decided.
	Policy uuid.UUID
}

// Decision is what the policies decide for a connection.
type Decision struct {
	Copy, Paste Op
}

// Decide applies the first policy of ps (already in the order they are
// tried) that names each operation.
func Decide(ps []Policy) Decision {
	var d Decision
	for _, p := range ps {
		for _, op := range p.Operations {
			o := &d.Copy
			if op == OpPaste {
				o = &d.Paste
			}
			if o.Decided {
				continue
			}
			*o = Op{Decided: true, Allowed: p.Action == ActionAllow, Policy: p.ID}
			if o.Allowed {
				if op == OpCopy {
					o.MaxChars, o.MaxBytes = p.CopyMaxChars, p.DownloadMaxBytes
				} else {
					o.MaxChars, o.MaxBytes = p.PasteMaxChars, p.UploadMaxBytes
				}
			}
		}
	}
	return d
}

// DecideTx returns what the active policies of org decide for user on
// account, in tx, a transaction scoped to org.
func DecideTx(ctx context.Context, tx pgx.Tx, org, user, account uuid.UUID) (Decision, error) {
	ps, err := ApplicableTx(ctx, tx, org, user, account)
	if err != nil {
		return Decision{}, err
	}
	return Decide(ps), nil
}

// ApplicableTx returns the active policies of org that apply to user on
// account, in the order they are tried. A disabled group still carries
// its refusals, never its permissions.
func ApplicableTx(ctx context.Context, tx pgx.Tx, org, user, account uuid.UUID) ([]Policy, error) {
	var asset uuid.UUID
	var node *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT a.id, a.node_id FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&asset, &node); err != nil {
		return nil, err
	}
	nodes := []uuid.UUID{}
	if node != nil {
		rows, err := tx.Query(ctx, `WITH RECURSIVE up(id, parent_id) AS (
				SELECT id, parent_id FROM nodes WHERE org_id = $1 AND id = $2
				UNION
				SELECT n.id, n.parent_id FROM nodes n JOIN up ON n.org_id = $1 AND n.id = up.parent_id
			) SELECT id FROM up`, org, *node)
		if err != nil {
			return nil, err
		}
		if nodes, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
			return nil, err
		}
	}
	type membership struct {
		id     uuid.UUID
		active bool
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.id, g.status = 'active' FROM group_members m
		JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id WHERE m.org_id = $1 AND m.user_id = $2`, org, user)
	if err != nil {
		return nil, err
	}
	memberships, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (membership, error) {
		var m membership
		return m, r.Scan(&m.id, &m.active)
	})
	if err != nil {
		return nil, err
	}
	groups, activeGroups := []uuid.UUID{}, []uuid.UUID{}
	for _, m := range memberships {
		groups = append(groups, m.id)
		if m.active {
			activeGroups = append(activeGroups, m.id)
		}
	}
	rows, err = tx.Query(ctx, "SELECT "+columns+` FROM clipboard_policies p
		WHERE p.org_id = $1 AND p.status = 'active'
		  AND (p.everyone OR p.user_filter <> '[]'
		       OR EXISTS (SELECT 1 FROM clipboard_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		           AND (s.user_id = $2 OR (s.group_id = ANY($3) AND (p.action = 'deny' OR s.group_id = ANY($4))))))
		  AND (NOT EXISTS (SELECT 1 FROM clipboard_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id)
		       OR EXISTS (SELECT 1 FROM clipboard_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id
		           AND (t.account_id = $5 OR t.asset_id = $6 OR t.node_id = ANY($7))))
		ORDER BY `+order, org, user, groups, activeGroups, account, asset, nodes)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, err
	}
	var userActive, userAll, target access.Attrs
	out := make([]Policy, 0, len(all))
	for _, p := range all {
		if len(p.UserFilter) > 0 {
			if userAll == nil {
				if userActive, userAll, err = access.UserAttrsTx(ctx, tx, org, user); err != nil {
					return nil, err
				}
			}
			attrs := userActive
			if p.Action == ActionDeny {
				attrs = userAll
			}
			if !p.UserFilter.Match(attrs) {
				continue
			}
		}
		if len(p.AssetFilter) > 0 || len(p.AccountNames) > 0 {
			if target == nil {
				if target, err = access.TargetAttrsTx(ctx, tx, org, account); err != nil {
					return nil, err
				}
			}
			if !p.AssetFilter.Match(target) {
				continue
			}
			if len(p.AccountNames) > 0 && !access.HasAccountName(p.AccountNames, target[access.AttrAccount][0]) {
				continue
			}
		}
		out = append(out, p)
	}
	return out, nil
}
