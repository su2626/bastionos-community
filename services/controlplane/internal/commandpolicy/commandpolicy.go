// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package commandpolicy holds the command policies of an organization
// (EP-CMD-01, ADR-0034, docs/features/COMMAND-POLICIES.md): which commands
// are refused, flagged or explicitly let through, for which users and
// accounts. The gateways evaluate them (package cmdpolicy); this package
// stores them, selects those that apply to a connection, and simulates
// them.
//
// Every function runs in a transaction scoped to one organization
// (store.DB.InOrg). Callers are responsible for the administrative
// permission; this package enforces the data invariants and records an
// audit event in the same transaction as each change. Errors are those of
// package iam (ErrNotFound, ErrConflict, ErrInvalid).
package commandpolicy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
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
	MaxSubjects  = 100
	MaxTargets   = 100
	MaxProtocols = 20
	// MaxReviewers is the most users, and the most groups, a review
	// policy names (ADR-0076).
	MaxReviewers = 50
	// DefaultReviewMinutes is how long a command waits for a review
	// unless the policy says otherwise; MaxReviewMinutes the longest.
	DefaultReviewMinutes = 5
	MaxReviewMinutes     = 30
)

// ProtocolSSH is the only protocol a review policy applies to: the SSH
// gateway is the one that holds a command for a review.
const ProtocolSSH = "ssh"

// ErrReviewProtocol means a review policy names another protocol than SSH (ADR-0076).
var ErrReviewProtocol = fmt.Errorf("%w: a review policy applies to ssh only", iam.ErrInvalid)

// ErrNoReviewer means a review policy names no user or group who
// approves.
var ErrNoReviewer = fmt.Errorf("%w: a review policy names a reviewer", iam.ErrInvalid)

// ErrUnknownReference is returned when a subject or target is not a
// member, group, node, asset or account of the organization.
var ErrUnknownReference = fmt.Errorf("%w: unknown subject or target", iam.ErrInvalid)

// Policy is a command policy.
type Policy struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Status      string
	Priority    int
	Action      string
	Match       string
	Patterns    []string
	IgnoreCase  bool
	// Protocols it applies to; empty for every protocol.
	Protocols []string
	// Users and Groups it applies to.
	Users, Groups []uuid.UUID
	// Everyone: written without users or groups, it applies to every
	// member. A policy whose named users all left has no subjects and
	// applies to nobody.
	Everyone bool
	// Nodes, Assets and Accounts it applies to; none for every account.
	Nodes, Assets, Accounts []uuid.UUID
	// ReviewUsers and ReviewGroups may approve the commands of a review
	// policy, which wait at most ReviewMinutes (ADR-0076).
	ReviewUsers, ReviewGroups []uuid.UUID
	ReviewMinutes             int
	Version                   int
	CreatedAt, UpdatedAt      time.Time
}

// Rule is what a gateway receives of p.
func (p Policy) Rule() cmdpolicy.Rule {
	return cmdpolicy.Rule{ID: p.ID.String(), Name: p.Name, Version: p.Version, Priority: p.Priority,
		Action: p.Action, Match: p.Match, Patterns: slices.Clone(p.Patterns), IgnoreCase: p.IgnoreCase}
}

// Input is a policy as written by an administrator. An empty Status keeps
// the current one (active for a new policy).
type Input struct {
	Name, Description, Status string
	Priority                  int
	Action, Match             string
	Patterns                  []string
	IgnoreCase                bool
	Protocols                 []string
	Users, Groups             []uuid.UUID
	Nodes, Assets, Accounts   []uuid.UUID
	// ReviewUsers, ReviewGroups and ReviewMinutes, for a review policy
	// only; ReviewMinutes 0 is the default.
	ReviewUsers, ReviewGroups []uuid.UUID
	ReviewMinutes             int
}

var protocolName = regexp.MustCompile(`^[a-z][a-z0-9]{0,19}$`)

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

// ErrPattern is a pattern that cannot be used; its message says why and
// may be shown to the administrator.
type ErrPattern struct{ Reason string }

func (e *ErrPattern) Error() string { return e.Reason }

// Unwrap makes an ErrPattern an iam.ErrInvalid.
func (e *ErrPattern) Unwrap() error { return iam.ErrInvalid }

// normalize checks in and returns the policy it describes in canonical
// form.
func (in Input) normalize() (Policy, error) {
	p := Policy{
		Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Status: in.Status,
		Priority: in.Priority, Action: in.Action, Match: in.Match, Patterns: slices.Clone(in.Patterns), IgnoreCase: in.IgnoreCase,
		Users: sorted(in.Users), Groups: sorted(in.Groups), Nodes: sorted(in.Nodes), Assets: sorted(in.Assets), Accounts: sorted(in.Accounts),
		Protocols: []string{}, ReviewUsers: sorted(in.ReviewUsers), ReviewGroups: sorted(in.ReviewGroups), ReviewMinutes: in.ReviewMinutes,
	}
	if p.ReviewMinutes == 0 {
		p.ReviewMinutes = DefaultReviewMinutes
	}
	subjects, targets := len(p.Users)+len(p.Groups), len(p.Nodes)+len(p.Assets)+len(p.Accounts)
	switch {
	case !validName(p.Name), len([]rune(p.Description)) > 1000,
		p.Status != "" && p.Status != StatusActive && p.Status != StatusDisabled,
		subjects > MaxSubjects, targets > MaxTargets,
		!distinct(p.Users), !distinct(p.Groups), !distinct(p.Nodes), !distinct(p.Assets), !distinct(p.Accounts),
		len(in.Protocols) > MaxProtocols,
		len(p.ReviewUsers) > MaxReviewers, len(p.ReviewGroups) > MaxReviewers,
		!distinct(p.ReviewUsers), !distinct(p.ReviewGroups),
		p.ReviewMinutes < 1 || p.ReviewMinutes > MaxReviewMinutes:
		return Policy{}, iam.ErrInvalid
	}
	for _, proto := range in.Protocols {
		if !protocolName.MatchString(proto) || slices.Contains(p.Protocols, proto) {
			return Policy{}, iam.ErrInvalid
		}
		p.Protocols = append(p.Protocols, proto)
	}
	slices.Sort(p.Protocols)
	reviewers := len(p.ReviewUsers) + len(p.ReviewGroups)
	if p.Action == cmdpolicy.ActionReview {
		// Only the SSH gateway holds a command, and someone must decide.
		if len(p.Protocols) == 0 {
			p.Protocols = []string{ProtocolSSH}
		}
		if !slices.Equal(p.Protocols, []string{ProtocolSSH}) {
			return Policy{}, ErrReviewProtocol
		}
		if reviewers == 0 {
			return Policy{}, ErrNoReviewer
		}
	} else if reviewers > 0 {
		return Policy{}, iam.ErrInvalid
	} else {
		p.ReviewMinutes = DefaultReviewMinutes // only a review waits
	}
	if err := p.Rule().Validate(); err != nil {
		return Policy{}, &ErrPattern{Reason: strings.TrimPrefix(err.Error(), cmdpolicy.ErrInvalid.Error()+": ")}
	}
	return p, nil
}

// Store is the command policy repository.
type Store struct{ db *store.DB }

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db} }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return iam.ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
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

const columns = `p.id, p.org_id, p.name, p.description, p.status, p.priority, p.action, p.match, p.patterns, p.ignore_case,
	p.protocols, p.everyone, p.version, p.created_at, p.updated_at,
	coalesce((SELECT array_agg(s.user_id ORDER BY s.user_id) FROM command_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.user_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(s.group_id ORDER BY s.group_id) FROM command_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.group_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.node_id ORDER BY t.node_id) FROM command_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.node_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.asset_id ORDER BY t.asset_id) FROM command_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.asset_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.account_id ORDER BY t.account_id) FROM command_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.account_id IS NOT NULL), '{}'),
	p.review_users, p.review_groups, p.review_minutes`

// order is the order policies are tried in, and listed in.
const order = "p.priority, lower(p.name), p.id"

func scan(row pgx.CollectableRow) (Policy, error) {
	var p Policy
	err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.Description, &p.Status, &p.Priority, &p.Action, &p.Match, &p.Patterns, &p.IgnoreCase,
		&p.Protocols, &p.Everyone, &p.Version, &p.CreatedAt, &p.UpdatedAt, &p.Users, &p.Groups, &p.Nodes, &p.Assets, &p.Accounts,
		&p.ReviewUsers, &p.ReviewGroups, &p.ReviewMinutes)
	return p, err
}

func get(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Policy, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM command_policies p WHERE p.org_id = $1 AND p.id = $2", org, id)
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
		{"SELECT count(*) FROM org_members WHERE org_id = $1 AND user_id = ANY($2)", p.ReviewUsers},
		{"SELECT count(*) FROM groups WHERE org_id = $1 AND id = ANY($2)", p.ReviewGroups},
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
	if _, err := tx.Exec(ctx, "DELETE FROM command_policy_subjects WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM command_policy_targets WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	for _, col := range []struct {
		table, column string
		ids           []uuid.UUID
	}{
		{"command_policy_subjects", "user_id", p.Users},
		{"command_policy_subjects", "group_id", p.Groups},
		{"command_policy_targets", "node_id", p.Nodes},
		{"command_policy_targets", "asset_id", p.Assets},
		{"command_policy_targets", "account_id", p.Accounts},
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
		Target: map[string]string{"command_policy_id": p.ID.String()},
		Data: audit.Change("command_policy", action, p.ID, map[string]any{
			"name": p.Name, "status": p.Status, "priority": p.Priority, "action": p.Action, "match": p.Match,
			"patterns": p.Patterns, "ignore_case": p.IgnoreCase, "protocols": p.Protocols, "version": p.Version,
			"subjects": len(p.Users) + len(p.Groups), "targets": len(p.Nodes) + len(p.Assets) + len(p.Accounts),
			"reviewers": len(p.ReviewUsers) + len(p.ReviewGroups), "review_minutes": p.ReviewMinutes}),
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
	id := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO command_policies (id, org_id, name, description, status, priority, action, match,
			patterns, ignore_case, protocols, everyone, review_users, review_groups, review_minutes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		id, org, p.Name, p.Description, p.Status, p.Priority, p.Action, p.Match, p.Patterns, p.IgnoreCase, p.Protocols,
		len(p.Users)+len(p.Groups) == 0, p.ReviewUsers, p.ReviewGroups, p.ReviewMinutes); err != nil {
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
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM command_policies WHERE org_id = $1 AND id = $2)", org, page.After).
				Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return iam.ErrInvalid // the policy the page ended with was deleted
			}
			after = `(p.priority, lower(p.name), p.id) > (SELECT c.priority, lower(c.name), c.id FROM command_policies c
				WHERE c.org_id = $1 AND c.id = $4)`
			args = append(args, page.After)
		}
		rows, err := tx.Query(ctx, "SELECT "+columns+` FROM command_policies p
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
		if err := tx.QueryRow(ctx, "SELECT status FROM command_policies WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).Scan(&status); err != nil {
			return err
		}
		if p.Status == "" {
			p.Status = status
		}
		if err := checkReferences(ctx, tx, org, p); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE command_policies SET name = $3, description = $4, status = $5, priority = $6, action = $7,
				match = $8, patterns = $9, ignore_case = $10, protocols = $11, everyone = $13, version = version + 1, updated_at = $12,
				review_users = $14, review_groups = $15, review_minutes = $16
			WHERE org_id = $1 AND id = $2`,
			org, id, p.Name, p.Description, p.Status, p.Priority, p.Action, p.Match, p.Patterns, p.IgnoreCase, p.Protocols,
			time.Now().UTC(), len(p.Users)+len(p.Groups) == 0, p.ReviewUsers, p.ReviewGroups, p.ReviewMinutes); err != nil {
			return err
		}
		if err := writeMembers(ctx, tx, org, id, p); err != nil {
			return err
		}
		var err error
		if out, err = get(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "update", out)
	})
	return out, err
}

// Delete deletes a policy. The commands it decided keep its name and
// version.
func (s *Store) Delete(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		p, err := get(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM command_policies WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "delete", p)
	})
}

// Scope is who and what a policy is selected for. A zero User or Account
// leaves that side unchecked (simulation without one).
type Scope struct {
	User     uuid.UUID
	Account  uuid.UUID
	Protocol string
	// Disabled includes disabled policies (simulation before enabling).
	Disabled bool
}

// ApplicableTx returns the policies of org that apply to sc, in the order
// they are tried: active (unless sc.Disabled), for sc.Protocol, naming no
// subject or the user (directly or through a group), and naming no target
// or the account, its asset or one of the asset's nodes or their
// ancestors. A disabled group carries denies and alerts, never allows:
// disabling a group never lets more through.
func ApplicableTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, sc Scope) ([]Policy, error) {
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
	activeGroups, allGroups := []uuid.UUID{}, []uuid.UUID{}
	if sc.User != uuid.Nil {
		rows, err := tx.Query(ctx, `SELECT DISTINCT g.id, g.status = 'active' FROM group_members m
			JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id
			WHERE m.org_id = $1 AND m.user_id = $2`, org, sc.User)
		if err != nil {
			return nil, err
		}
		var gid uuid.UUID
		var active bool
		if _, err := pgx.ForEachRow(rows, []any{&gid, &active}, func() error {
			allGroups = append(allGroups, gid)
			if active {
				activeGroups = append(activeGroups, gid)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, "SELECT "+columns+` FROM command_policies p
		WHERE p.org_id = $1 AND (p.status = 'active' OR $9)
		  AND (cardinality(p.protocols) = 0 OR $2 = ANY(p.protocols))
		  AND (p.everyone
		       OR EXISTS (SELECT 1 FROM command_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id
		           AND ($3::uuid IS NULL OR s.user_id = $3 OR s.group_id = ANY(CASE WHEN p.action = 'allow' THEN $4::uuid[] ELSE $5::uuid[] END))))
		  AND ($6::uuid IS NULL
		       OR NOT EXISTS (SELECT 1 FROM command_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id)
		       OR EXISTS (SELECT 1 FROM command_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id
		           AND (t.account_id = $6 OR t.asset_id = $7 OR t.node_id = ANY($8))))
		ORDER BY `+order,
		org, sc.Protocol, nullable(sc.User), activeGroups, allGroups, nullable(sc.Account), asset, nodes, sc.Disabled)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scan)
}

func nullable(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// Rules are the gateways' form of policies.
func Rules(ps []Policy) []cmdpolicy.Rule {
	out := make([]cmdpolicy.Rule, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Rule())
	}
	return out
}

// Kind is the language the gateway reads commands of protocol in.
func Kind(protocol string) cmdpolicy.Kind {
	switch protocol {
	case "postgresql":
		return cmdpolicy.PostgreSQL
	case "mysql":
		return cmdpolicy.MySQL
	case "redis":
		return cmdpolicy.Redis
	case "mongodb":
		return cmdpolicy.MongoDB
	case "sqlserver":
		return cmdpolicy.SQLServer
	case "kubernetes":
		return cmdpolicy.Kubernetes
	case "oracle":
		return cmdpolicy.Oracle
	}
	return cmdpolicy.Shell
}

// Match is a policy that matches a simulated command.
type Match struct {
	Policy  Policy
	Pattern string
	// Decides is set on the first active match: the gateway applies it.
	Decides bool
}

// Simulate evaluates command as a gateway would for sc, without running
// it, and returns every policy that matches, in order.
func (s *Store) Simulate(ctx context.Context, org uuid.UUID, sc Scope, command string) ([]Match, error) {
	var out []Match
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		ps, err := ApplicableTx(ctx, tx, org, sc)
		if err != nil {
			return err
		}
		byID := make(map[string]Policy, len(ps))
		for _, p := range ps {
			byID[p.ID.String()] = p
		}
		set, err := cmdpolicy.Compile(Rules(ps))
		if err != nil {
			return err
		}
		decided := false
		for _, v := range set.All(command, Kind(sc.Protocol)) {
			p := byID[v.Rule.ID]
			m := Match{Policy: p, Pattern: v.Pattern}
			if !decided && p.Status == StatusActive {
				m.Decides, decided = true, true
			}
			out = append(out, m)
		}
		return nil
	})
	return out, err
}

// Check validates in as Create and Replace do, without the references.
func Check(in Input) error {
	_, err := in.normalize()
	return err
}
