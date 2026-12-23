// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package maskpolicy holds the masking policies of an organization
// (ADR-0108, docs/features/DATA-MASKING.md): which columns the SQL
// workbench shows masked, how, for which users and database accounts. The
// gateway masks (package datamask); this package stores the policies and
// selects those that apply to a connection.
//
// Every function runs in a transaction scoped to one organization
// (store.DB.InOrg). Callers are responsible for the administrative
// permission; this package enforces the data invariants and records an
// audit event in the same transaction as each change. Errors are those of
// package iam (ErrNotFound, ErrConflict, ErrInvalid).
package maskpolicy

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

	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Statuses.
const (
	StatusActive   = iam.StatusActive
	StatusDisabled = iam.StatusDisabled
)

// Limits, matching the API contract.
const (
	MaxSubjects = 100
	MaxTargets  = 100
)

// Protocols are the protocols whose results are masked: those the SQL
// workbench opens. A policy written without protocols applies to all.
var Protocols = []string{"mysql", "oracle", "postgresql", "sqlserver"}

// ErrUnknownReference is returned when a subject or target is not a
// member, group, node, asset or account of the organization.
var ErrUnknownReference = fmt.Errorf("%w: unknown subject or target", iam.ErrInvalid)

// Policy is a masking policy.
type Policy struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	Priority    int
	// Columns are the patterns of the column names it masks.
	Columns   []string
	Method    string
	KeepStart int
	KeepEnd   int
	// MaskText is what a redacted value shows (ADR-0160).
	MaskText string
	// UserFilter and AssetFilter name users and targets by attributes;
	// AccountNames keeps only the accounts of these usernames (ADR-0160).
	UserFilter, AssetFilter access.Filter
	AccountNames            []string
	// Protocols it applies to; empty for every SQL protocol.
	Protocols []string
	// Users and Groups it applies to.
	Users, Groups []uuid.UUID
	// Everyone: written without users or groups, it applies to every
	// member. A policy whose named users all left has no subjects and
	// applies to nobody.
	Everyone bool
	// Nodes, Assets and Accounts it applies to; none for every account.
	Nodes, Assets, Accounts []uuid.UUID
	Version                 int
	CreatedAt, UpdatedAt    time.Time
}

// Rule is what the gateway receives of p.
func (p Policy) Rule() datamask.Rule {
	return datamask.Rule{ID: p.ID.String(), Name: p.Name, Version: p.Version, Priority: p.Priority,
		Columns: slices.Clone(p.Columns), Method: p.Method, KeepStart: p.KeepStart, KeepEnd: p.KeepEnd, MaskText: p.MaskText}
}

// Rules are the gateway's form of policies.
func Rules(ps []Policy) []datamask.Rule {
	out := make([]datamask.Rule, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Rule())
	}
	return out
}

// Input is a policy as written by an administrator. An empty Status keeps
// the current one (active for a new policy).
type Input struct {
	Name, Description, Status string
	Priority                  int
	Columns                   []string
	Method                    string
	KeepStart, KeepEnd        int
	MaskText                  string // empty: datamask.Redacted
	UserFilter, AssetFilter   access.Filter
	AccountNames              []string
	Protocols                 []string
	Users, Groups             []uuid.UUID
	Nodes, Assets, Accounts   []uuid.UUID
}

func validName(s string) bool {
	if s == "" || len([]rune(s)) > 128 || s != strings.TrimSpace(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

func distinct(ids []uuid.UUID) bool {
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func sorted(ids []uuid.UUID) []uuid.UUID {
	out := slices.Clone(ids)
	if out == nil {
		out = []uuid.UUID{}
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return out
}

// ErrRule is a rule that cannot be used; its message says why and may be
// shown to the administrator.
type ErrRule struct{ Reason string }

func (e *ErrRule) Error() string { return e.Reason }

// Unwrap makes an ErrRule an iam.ErrInvalid.
func (e *ErrRule) Unwrap() error { return iam.ErrInvalid }

// normalize checks in and returns the policy it describes in canonical
// form.
func (in Input) normalize() (Policy, error) {
	p := Policy{
		Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Status: in.Status,
		Priority: in.Priority, Columns: []string{}, Method: in.Method, KeepStart: in.KeepStart, KeepEnd: in.KeepEnd,
		Users: sorted(in.Users), Groups: sorted(in.Groups), Nodes: sorted(in.Nodes), Assets: sorted(in.Assets), Accounts: sorted(in.Accounts),
		Protocols: []string{}, MaskText: in.MaskText,
	}
	if p.MaskText == "" {
		p.MaskText = datamask.Redacted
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
	subjects, targets := len(p.Users)+len(p.Groups), len(p.Nodes)+len(p.Assets)+len(p.Accounts)
	p.Everyone = subjects == 0 && len(p.UserFilter) == 0
	switch {
	case subjects > 0 && len(p.UserFilter) > 0, targets > 0 && len(p.AssetFilter) > 0:
		return Policy{}, iam.ErrInvalid
	case !validName(p.Name), len([]rune(p.Description)) > 1000,
		p.Status != "" && p.Status != StatusActive && p.Status != StatusDisabled,
		p.Priority < datamask.MinPriority || p.Priority > datamask.MaxPriority,
		subjects > MaxSubjects, targets > MaxTargets,
		!distinct(p.Users), !distinct(p.Groups), !distinct(p.Nodes), !distinct(p.Assets), !distinct(p.Accounts),
		len(in.Protocols) > len(Protocols):
		return Policy{}, iam.ErrInvalid
	}
	for _, proto := range in.Protocols {
		if !slices.Contains(Protocols, proto) || slices.Contains(p.Protocols, proto) {
			return Policy{}, iam.ErrInvalid
		}
		p.Protocols = append(p.Protocols, proto)
	}
	slices.Sort(p.Protocols)
	// Patterns are matched regardless of case: kept as written, without
	// duplicates.
	for _, c := range in.Columns {
		c = strings.TrimSpace(c)
		if slices.ContainsFunc(p.Columns, func(x string) bool { return strings.EqualFold(x, c) }) {
			continue
		}
		p.Columns = append(p.Columns, c)
	}
	if err := p.Rule().Validate(); err != nil {
		return Policy{}, &ErrRule{Reason: strings.TrimPrefix(err.Error(), datamask.ErrInvalid.Error()+": ")}
	}
	return p, nil
}

// Check validates in as Create and Replace do, without the references.
func Check(in Input) error {
	_, err := in.normalize()
	return err
}

// Scope is who and what a policy is selected for.
type Scope struct {
	User     uuid.UUID
	Account  uuid.UUID
	Protocol string
	// Disabled includes disabled policies.
	Disabled bool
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

// Store is the masking policy repository.
type Store struct{ db *store.DB }

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db} }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return iam.ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
}

const columns = `p.id, p.org_id, p.name, p.description, p.status, p.priority, p.columns, p.method, p.keep_start, p.keep_end,
	p.protocols, p.everyone, p.version, p.created_at, p.updated_at, p.mask_text, p.user_filter, p.asset_filter, p.account_names,
	coalesce((SELECT array_agg(s.user_id ORDER BY s.user_id) FROM masking_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.user_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(s.group_id ORDER BY s.group_id) FROM masking_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.group_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.node_id ORDER BY t.node_id) FROM masking_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.node_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.asset_id ORDER BY t.asset_id) FROM masking_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.asset_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.account_id ORDER BY t.account_id) FROM masking_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.account_id IS NOT NULL), '{}')`

// order is the order policies are tried in, and listed in.
const order = "p.priority, lower(p.name), p.id"

func scan(row pgx.CollectableRow) (Policy, error) {
	var p Policy
	var uf, af []byte
	err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.Description, &p.Status, &p.Priority, &p.Columns, &p.Method, &p.KeepStart, &p.KeepEnd,
		&p.Protocols, &p.Everyone, &p.Version, &p.CreatedAt, &p.UpdatedAt, &p.MaskText, &uf, &af, &p.AccountNames,
		&p.Users, &p.Groups, &p.Nodes, &p.Assets, &p.Accounts)
	if err != nil {
		return Policy{}, err
	}
	if p.UserFilter, err = access.DecodeFilter(uf); err != nil {
		return Policy{}, err
	}
	p.AssetFilter, err = access.DecodeFilter(af)
	return p, err
}

func get(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Policy, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM masking_policies p WHERE p.org_id = $1 AND p.id = $2", org, id)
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
	if _, err := tx.Exec(ctx, "DELETE FROM masking_policy_subjects WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM masking_policy_targets WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	for _, col := range []struct {
		table, column string
		ids           []uuid.UUID
	}{
		{"masking_policy_subjects", "user_id", p.Users},
		{"masking_policy_subjects", "group_id", p.Groups},
		{"masking_policy_targets", "node_id", p.Nodes},
		{"masking_policy_targets", "asset_id", p.Assets},
		{"masking_policy_targets", "account_id", p.Accounts},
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
		Target: map[string]string{"masking_policy_id": p.ID.String()},
		Data: audit.Change("masking_policy", action, p.ID, map[string]any{
			"name": p.Name, "status": p.Status, "priority": p.Priority, "columns": p.Columns, "method": p.Method,
			"keep_start": p.KeepStart, "keep_end": p.KeepEnd, "protocols": p.Protocols, "version": p.Version,
			"subjects": len(p.Users) + len(p.Groups), "targets": len(p.Nodes) + len(p.Assets) + len(p.Accounts),
			"mask_text": p.MaskText, "user_filter": len(p.UserFilter), "asset_filter": len(p.AssetFilter),
			"account_names": len(p.AccountNames)}),
	})
}

// CreateTx creates a policy in tx, a transaction scoped to org.
func CreateTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, in Input) (Policy, error) {
	p, err := in.normalize()
	if err != nil {
		return Policy{}, err
	}
	if p.Status == "" {
		p.Status = StatusActive
	}
	if err := checkReferences(ctx, tx, org, p); err != nil {
		return Policy{}, mapError(err)
	}
	uf, af, err := filters(p)
	if err != nil {
		return Policy{}, err
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO masking_policies (id, org_id, name, description, status, priority, columns, method,
			keep_start, keep_end, protocols, everyone, mask_text, user_filter, asset_filter, account_names)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		id, org, p.Name, p.Description, p.Status, p.Priority, p.Columns, p.Method, p.KeepStart, p.KeepEnd, p.Protocols,
		p.Everyone, p.MaskText, uf, af, p.AccountNames); err != nil {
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
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM masking_policies WHERE org_id = $1 AND id = $2)", org, page.After).
				Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return iam.ErrInvalid // the policy the page ended with was deleted
			}
			after = `(p.priority, lower(p.name), p.id) > (SELECT c.priority, lower(c.name), c.id FROM masking_policies c
				WHERE c.org_id = $1 AND c.id = $4)`
			args = append(args, page.After)
		}
		rows, err := tx.Query(ctx, "SELECT "+columns+` FROM masking_policies p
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
		if err := tx.QueryRow(ctx, "SELECT status FROM masking_policies WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&status); err != nil {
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
		if _, err := tx.Exec(ctx, `UPDATE masking_policies SET name = $3, description = $4, status = $5, priority = $6, columns = $7,
				method = $8, keep_start = $9, keep_end = $10, protocols = $11, everyone = $13, version = version + 1, updated_at = $12,
				mask_text = $14, user_filter = $15, asset_filter = $16, account_names = $17
			WHERE org_id = $1 AND id = $2`,
			org, id, p.Name, p.Description, p.Status, p.Priority, p.Columns, p.Method, p.KeepStart, p.KeepEnd, p.Protocols,
			time.Now().UTC(), p.Everyone, p.MaskText, uf, af, p.AccountNames); err != nil {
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

// Delete deletes a policy. Connections already open keep masking with
// it until they end.
func (s *Store) Delete(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		p, err := get(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM masking_policies WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "delete", p)
	})
}

// ApplicableTx returns the policies of org that apply to sc, in the order
// they are tried: active (unless sc.Disabled), for sc.Protocol, naming no
// subject or the user (directly or through a group, active or not), and
// naming no target or the account, its asset or one of the asset's nodes
// or their ancestors. Only SQL protocols are masked: another applies none.
func ApplicableTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, sc Scope) ([]Policy, error) {
	if !slices.Contains(Protocols, sc.Protocol) {
		return nil, nil
	}
	var asset uuid.UUID
	nodes := []uuid.UUID{}
	if sc.Account != uuid.Nil {
		var node *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT a.id, a.node_id FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, sc.Account).Scan(&asset, &node); err != nil {
			return nil, err
		}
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
	}
	groups := []uuid.UUID{}
	if sc.User != uuid.Nil {
		// A disabled group still masks: disabling a group never shows more.
		rows, err := tx.Query(ctx, `SELECT DISTINCT m.group_id FROM group_members m WHERE m.org_id = $1 AND m.user_id = $2`, org, sc.User)
		if err != nil {
			return nil, err
		}
		if groups, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, "SELECT "+columns+` FROM masking_policies p
		WHERE p.org_id = $1 AND (p.status = 'active' OR $8)
		  AND (cardinality(p.protocols) = 0 OR $2 = ANY(p.protocols))
		  AND (p.everyone OR p.user_filter <> '[]'
		       OR EXISTS (SELECT 1 FROM masking_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		           AND ($3::uuid IS NULL OR s.user_id = $3 OR s.group_id = ANY($4::uuid[]))))
		  AND ($5::uuid IS NULL
		       OR NOT EXISTS (SELECT 1 FROM masking_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id)
		       OR EXISTS (SELECT 1 FROM masking_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id
		           AND (t.account_id = $5 OR t.asset_id = $6 OR t.node_id = ANY($7))))
		ORDER BY `+order,
		org, sc.Protocol, nullable(sc.User), groups, nullable(sc.Account), asset, nodes, sc.Disabled)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, err
	}
	// The attribute filters and account names (ADR-0160). Without a user
	// or an account to test, a filter holds: masking more never shows
	// more. A disabled group still masks.
	var user, target access.Attrs
	out := make([]Policy, 0, len(all))
	for _, p := range all {
		if len(p.UserFilter) > 0 && sc.User != uuid.Nil {
			if user == nil {
				if _, user, err = access.UserAttrsTx(ctx, tx, org, sc.User); err != nil {
					return nil, err
				}
			}
			if !p.UserFilter.Match(user) {
				continue
			}
		}
		if (len(p.AssetFilter) > 0 || len(p.AccountNames) > 0) && sc.Account != uuid.Nil {
			if target == nil {
				if target, err = access.TargetAttrsTx(ctx, tx, org, sc.Account); err != nil {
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

// filters returns the stored form of the filters of p.
func filters(p Policy) (users, assets []byte, err error) {
	if users, err = access.EncodeFilter(p.UserFilter); err != nil {
		return nil, nil, err
	}
	assets, err = access.EncodeFilter(p.AssetFilter)
	return users, assets, err
}

func nullable(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}
