// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package access holds the access policies of the control plane
// (EP-AUTHZ-02, ADR-0006, docs/features/ACCESS-POLICIES.md): who may open
// a session to which account, with which protocols and under which
// conditions, and the evaluator that decides a connection.
//
// Every function runs in a transaction scoped to one organization
// (store.DB.InOrg). Callers are responsible for the administrative
// permission; this package enforces the data invariants and records an
// audit event in the same transaction as each change. Errors are those of
// package iam (ErrNotFound, ErrConflict, ErrInvalid).
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // schedules name IANA zones; images may have no zoneinfo
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Effects and statuses.
const (
	EffectAllow    = "allow"
	EffectDeny     = "deny"
	StatusActive   = iam.StatusActive
	StatusDisabled = iam.StatusDisabled
)

// Actions a policy grants (allow) or takes away (deny), ADR-0024.
const (
	ActionConnect  = "connect"  // shells and commands
	ActionDownload = "download" // reading files (SFTP)
	ActionUpload   = "upload"   // sending and changing files (SFTP)
	ActionExport   = "export"   // downloading tables from the SQL workbench (ADR-0093)
)

// AllActions lists every action, in their canonical (sorted) order.
var AllActions = []string{ActionConnect, ActionDownload, ActionExport, ActionUpload}

// DefaultActions are the actions of a policy written without any: an allow
// grants shells and commands only, a deny takes everything away.
func DefaultActions(effect string) []string {
	if effect == EffectDeny {
		return slices.Clone(AllActions)
	}
	return []string{ActionConnect}
}

// Limits, matching the API contract and the database.
const (
	MaxSubjects  = 100
	MaxTargets   = 100
	MaxProtocols = 20
	MaxCIDRs     = 50
	MaxWindows   = 84
	// Priorities (ADR-0160): lower decides first; DefaultPriority for a
	// policy written without one.
	MinPriority     = 1
	MaxPriority     = 1000
	DefaultPriority = 50
)

// ErrUnknownReference is returned when a subject or target is not a
// member, group, node, asset or account of the organization.
var ErrUnknownReference = fmt.Errorf("%w: unknown subject or target", iam.ErrInvalid)

// ErrManaged refuses changing a policy granted by a module: it is only deleted.
var ErrManaged = errors.New("policy managed by a module")

// Window is a weekly time window: the days it applies on, and the minutes
// of the day it starts at (inclusive) and ends at (exclusive).
type Window struct {
	Days       []time.Weekday
	Start, End int
}

// Policy is an access policy.
type Policy struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	Name        string
	Description string
	Effect      string
	Status      string
	// Priority: only the matching policies of the best (lowest)
	// priority decide a connection (ADR-0160).
	Priority int
	Users    []uuid.UUID
	Groups   []uuid.UUID
	// AllUsers names every member; UserFilter names the members whose
	// attributes it matches (ADR-0160). One form at a time.
	AllUsers   bool
	UserFilter Filter
	Nodes      []uuid.UUID
	Assets     []uuid.UUID
	Accounts   []uuid.UUID
	// AllAssets names every account; AssetFilter the accounts whose asset
	// (and username) it matches. AccountNames, when not empty, keeps only
	// the accounts of these usernames, whatever names the targets.
	AllAssets    bool
	AssetFilter  Filter
	AccountNames []string
	Protocols    []string // empty: every protocol
	SourceCIDRs  []netip.Prefix
	// SourceRanges are address ranges, next to SourceCIDRs.
	SourceRanges []Range
	ValidFrom    *time.Time
	ValidUntil   *time.Time
	TimeZone     string
	Schedule     []Window // empty: any time
	// Actions are granted by an allow and taken away by a deny; sorted,
	// at least one.
	Actions []string
	// ManagedBy names the premium module that granted this access
	// (ADR-0075), "" for an administrator's policy; Reference is the
	// module's request.
	ManagedBy, Reference string
	// ConfirmUsers and ConfirmGroups, for an allow, must confirm each
	// connection it grants, waiting at most ConfirmMinutes (ADR-0138); 0
	// asks for no confirmation.
	ConfirmUsers, ConfirmGroups []uuid.UUID
	ConfirmMinutes              int
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
}

// Input is a policy as written by an administrator. An empty Status keeps
// the current one (active for a new policy); an empty TimeZone is UTC.
type Input struct {
	Name, Description, Effect, Status string
	// Priority 0 is DefaultPriority.
	Priority                int
	Users, Groups           []uuid.UUID
	AllUsers                bool
	UserFilter              Filter
	Nodes, Assets, Accounts []uuid.UUID
	AllAssets               bool
	AssetFilter             Filter
	AccountNames            []string
	Protocols               []string
	SourceCIDRs             []string
	SourceRanges            []string
	ValidFrom, ValidUntil   *time.Time
	TimeZone                string
	Schedule                []Window
	// Actions empty means DefaultActions(Effect).
	Actions []string
	// ConfirmUsers and ConfirmGroups confirm each connection of an allow,
	// within ConfirmMinutes (1 to 30; 0 is DefaultConfirmMinutes when
	// reviewers are named).
	ConfirmUsers, ConfirmGroups []uuid.UUID
	ConfirmMinutes              int
}

// Confirmation limits (ADR-0138).
const (
	MaxConfirmReviewers   = 50
	MaxConfirmMinutes     = 30
	DefaultConfirmMinutes = 5
)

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

// normalize checks in and returns the policy fields it describes, in
// canonical form (sorted, masked networks).
func (in Input) normalize() (Policy, error) {
	p := Policy{
		Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Effect: in.Effect, Status: in.Status,
		Priority: in.Priority, AllUsers: in.AllUsers, AllAssets: in.AllAssets,
		Users: sorted(in.Users), Groups: sorted(in.Groups), Nodes: sorted(in.Nodes), Assets: sorted(in.Assets), Accounts: sorted(in.Accounts),
		ValidFrom: utc(in.ValidFrom), ValidUntil: utc(in.ValidUntil), TimeZone: in.TimeZone,
		Protocols: []string{}, SourceCIDRs: []netip.Prefix{}, Schedule: []Window{},
		ConfirmUsers: sorted(in.ConfirmUsers), ConfirmGroups: sorted(in.ConfirmGroups), ConfirmMinutes: in.ConfirmMinutes,
	}
	if reviewers := len(p.ConfirmUsers) + len(p.ConfirmGroups); reviewers == 0 {
		if p.ConfirmMinutes != 0 {
			return Policy{}, iam.ErrInvalid
		}
	} else {
		if p.ConfirmMinutes == 0 {
			p.ConfirmMinutes = DefaultConfirmMinutes
		}
		if p.Effect != EffectAllow || len(p.ConfirmUsers) > MaxConfirmReviewers || len(p.ConfirmGroups) > MaxConfirmReviewers ||
			!distinct(p.ConfirmUsers) || !distinct(p.ConfirmGroups) || p.ConfirmMinutes < 1 || p.ConfirmMinutes > MaxConfirmMinutes {
			return Policy{}, iam.ErrInvalid
		}
	}
	if len(in.Actions) == 0 {
		p.Actions = DefaultActions(in.Effect)
	} else {
		p.Actions = slices.Clone(in.Actions)
		slices.Sort(p.Actions)
		if len(slices.Compact(slices.Clone(p.Actions))) != len(p.Actions) {
			return Policy{}, iam.ErrInvalid
		}
		for _, a := range p.Actions {
			if !slices.Contains(AllActions, a) {
				return Policy{}, iam.ErrInvalid
			}
		}
	}
	if p.TimeZone == "" {
		p.TimeZone = "UTC"
	}
	if p.Priority == 0 {
		p.Priority = DefaultPriority
	}
	var err error
	if p.UserFilter, err = NormalizeFilter(in.UserFilter, UserAttrs); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	if p.AssetFilter, err = NormalizeFilter(in.AssetFilter, AssetAttrs); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	if p.AccountNames, err = NormalizeAccountNames(in.AccountNames); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	if p.SourceRanges, err = NormalizeRanges(in.SourceRanges); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	subjects, targets := len(p.Users)+len(p.Groups), len(p.Nodes)+len(p.Assets)+len(p.Accounts)
	// One form of subjects (every user, a filter, or names), one form of
	// targets.
	subjectForms, targetForms := 0, 0
	for _, used := range []bool{p.AllUsers, len(p.UserFilter) > 0, subjects > 0} {
		if used {
			subjectForms++
		}
	}
	for _, used := range []bool{p.AllAssets, len(p.AssetFilter) > 0, targets > 0} {
		if used {
			targetForms++
		}
	}
	switch {
	case !validName(p.Name), len([]rune(p.Description)) > 1000,
		p.Effect != EffectAllow && p.Effect != EffectDeny,
		p.Status != "" && p.Status != StatusActive && p.Status != StatusDisabled,
		p.Priority < MinPriority, p.Priority > MaxPriority,
		subjectForms != 1, subjects > MaxSubjects, targetForms != 1, targets > MaxTargets,
		len(in.SourceCIDRs)+len(in.SourceRanges) > MaxCIDRs,
		!distinct(p.Users), !distinct(p.Groups), !distinct(p.Nodes), !distinct(p.Assets), !distinct(p.Accounts),
		len(in.Protocols) > MaxProtocols, len(in.SourceCIDRs) > MaxCIDRs, len(in.Schedule) > MaxWindows,
		p.ValidFrom != nil && p.ValidUntil != nil && !p.ValidFrom.Before(*p.ValidUntil):
		return Policy{}, iam.ErrInvalid
	}
	if p.TimeZone == "Local" || len(p.TimeZone) > 64 {
		return Policy{}, iam.ErrInvalid
	}
	if _, err := time.LoadLocation(p.TimeZone); err != nil {
		return Policy{}, iam.ErrInvalid
	}
	for _, proto := range in.Protocols {
		if !protocolName.MatchString(proto) || slices.Contains(p.Protocols, proto) {
			return Policy{}, iam.ErrInvalid
		}
		p.Protocols = append(p.Protocols, proto)
	}
	slices.Sort(p.Protocols)
	for _, c := range in.SourceCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return Policy{}, iam.ErrInvalid
		}
		prefix = canonPrefix(prefix)
		if !slices.Contains(p.SourceCIDRs, prefix) {
			p.SourceCIDRs = append(p.SourceCIDRs, prefix)
		}
	}
	slices.SortFunc(p.SourceCIDRs, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	for _, w := range in.Schedule {
		days := slices.Clone(w.Days)
		slices.Sort(days)
		if len(days) == 0 || len(slices.Compact(slices.Clone(days))) != len(days) || days[0] < time.Sunday || days[len(days)-1] > time.Saturday ||
			w.Start < 0 || w.End > 24*60 || w.Start >= w.End {
			return Policy{}, iam.ErrInvalid
		}
		p.Schedule = append(p.Schedule, Window{Days: days, Start: w.Start, End: w.End})
	}
	return p, nil
}

func sorted(ids []uuid.UUID) []uuid.UUID {
	out := slices.Clone(ids)
	if out == nil {
		out = []uuid.UUID{}
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return out
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC().Truncate(time.Microsecond) // PostgreSQL precision
	return &u
}

// windowJSON is the stored form of a schedule window.
type windowJSON struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// DayName returns the API name of d ("mon"…).
func DayName(d time.Weekday) string { return dayNames[d] }

// ParseDay returns the weekday of an API name.
func ParseDay(s string) (time.Weekday, bool) {
	i := slices.Index(dayNames, s)
	return time.Weekday(i), i >= 0
}

// FormatMinute returns HH:MM for a minute of the day (24:00 for the end).
func FormatMinute(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// ParseMinute parses HH:MM (00:00 to 24:00) into a minute of the day.
func ParseMinute(s string) (int, bool) {
	var h, m int
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil || h < 0 || m < 0 || m > 59 || h > 24 || (h == 24 && m != 0) {
		return 0, false
	}
	return h*60 + m, true
}

func encodeSchedule(ws []Window) ([]byte, error) {
	out := make([]windowJSON, 0, len(ws))
	for _, w := range ws {
		days := make([]string, 0, len(w.Days))
		for _, d := range w.Days {
			days = append(days, DayName(d))
		}
		out = append(out, windowJSON{Days: days, Start: FormatMinute(w.Start), End: FormatMinute(w.End)})
	}
	return json.Marshal(out)
}

func decodeSchedule(b []byte) ([]Window, error) {
	var in []windowJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	out := make([]Window, 0, len(in))
	for _, w := range in {
		var days []time.Weekday
		for _, d := range w.Days {
			wd, ok := ParseDay(d)
			if !ok {
				return nil, errors.New("stored schedule: bad day")
			}
			days = append(days, wd)
		}
		start, ok1 := ParseMinute(w.Start)
		end, ok2 := ParseMinute(w.End)
		if !ok1 || !ok2 {
			return nil, errors.New("stored schedule: bad time")
		}
		out = append(out, Window{Days: days, Start: start, End: end})
	}
	return out, nil
}

// Store is the access policy repository and evaluator.
type Store struct {
	db *store.DB
	// Tasks records the passes of the end notice (ADR-0128).
	Tasks *tasks.Recorder
}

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

const policyColumns = `p.id, p.org_id, p.name, p.description, p.effect, p.status, p.protocols, p.source_cidrs::text[],
	p.valid_from, p.valid_until, p.time_zone, p.schedule, p.actions, p.created_at, p.updated_at,
	coalesce((SELECT array_agg(s.user_id ORDER BY s.user_id) FROM access_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.user_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(s.group_id ORDER BY s.group_id) FROM access_policy_subjects s WHERE s.org_id = p.org_id AND s.policy_id = p.id AND s.group_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.node_id ORDER BY t.node_id) FROM access_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.node_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.asset_id ORDER BY t.asset_id) FROM access_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.asset_id IS NOT NULL), '{}'),
	coalesce((SELECT array_agg(t.account_id ORDER BY t.account_id) FROM access_policy_targets t WHERE t.org_id = p.org_id AND t.policy_id = p.id AND t.account_id IS NOT NULL), '{}'),
	coalesce(p.managed_by, ''), coalesce(p.reference, ''), p.confirm_users, p.confirm_groups, p.confirm_minutes,
	p.priority, p.all_users, p.user_filter, p.all_assets, p.asset_filter, p.account_names, p.source_ranges`

func scanPolicy(row pgx.CollectableRow) (Policy, error) {
	var p Policy
	var cidrs, ranges []string
	var schedule, userFilter, assetFilter []byte
	if err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.Description, &p.Effect, &p.Status, &p.Protocols, &cidrs,
		&p.ValidFrom, &p.ValidUntil, &p.TimeZone, &schedule, &p.Actions, &p.CreatedAt, &p.UpdatedAt,
		&p.Users, &p.Groups, &p.Nodes, &p.Assets, &p.Accounts, &p.ManagedBy, &p.Reference,
		&p.ConfirmUsers, &p.ConfirmGroups, &p.ConfirmMinutes,
		&p.Priority, &p.AllUsers, &userFilter, &p.AllAssets, &assetFilter, &p.AccountNames, &ranges); err != nil {
		return Policy{}, err
	}
	var ferr error
	if p.UserFilter, ferr = DecodeFilter(userFilter); ferr != nil {
		return Policy{}, errors.New("stored policy: bad user filter")
	}
	if p.AssetFilter, ferr = DecodeFilter(assetFilter); ferr != nil {
		return Policy{}, errors.New("stored policy: bad asset filter")
	}
	if p.SourceRanges, ferr = ParseRanges(ranges); ferr != nil {
		return Policy{}, errors.New("stored policy: bad address range")
	}
	p.SourceCIDRs = make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return Policy{}, errors.New("stored policy: bad network")
		}
		p.SourceCIDRs = append(p.SourceCIDRs, prefix)
	}
	var err error
	p.Schedule, err = decodeSchedule(schedule)
	return p, err
}

func getPolicy(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Policy, error) {
	rows, err := tx.Query(ctx, "SELECT "+policyColumns+" FROM access_policies p WHERE p.org_id = $1 AND p.id = $2", org, id)
	if err != nil {
		return Policy{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanPolicy)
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
		{"SELECT count(*) FROM org_members WHERE org_id = $1 AND user_id = ANY($2)", p.ConfirmUsers},
		{"SELECT count(*) FROM groups WHERE org_id = $1 AND id = ANY($2)", p.ConfirmGroups},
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
	if _, err := tx.Exec(ctx, "DELETE FROM access_policy_subjects WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM access_policy_targets WHERE org_id = $1 AND policy_id = $2", org, id); err != nil {
		return err
	}
	for _, col := range []struct {
		table, column string
		ids           []uuid.UUID
	}{
		{"access_policy_subjects", "user_id", p.Users},
		{"access_policy_subjects", "group_id", p.Groups},
		{"access_policy_targets", "node_id", p.Nodes},
		{"access_policy_targets", "asset_id", p.Assets},
		{"access_policy_targets", "account_id", p.Accounts},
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

// filters returns the stored form of the filters of p.
func filters(p Policy) (users, assets []byte, err error) {
	if users, err = EncodeFilter(p.UserFilter); err != nil {
		return nil, nil, err
	}
	assets, err = EncodeFilter(p.AssetFilter)
	return users, assets, err
}

func cidrStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func changed(ctx context.Context, tx pgx.Tx, org uuid.UUID, action string, p Policy) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
		Target: map[string]string{"access_policy_id": p.ID.String()},
		Data: audit.Change("access_policy", action, p.ID, map[string]any{
			"name": p.Name, "effect": p.Effect, "status": p.Status, "actions": p.Actions,
			"subjects": len(p.Users) + len(p.Groups), "targets": len(p.Nodes) + len(p.Assets) + len(p.Accounts),
			"priority": p.Priority, "all_users": p.AllUsers, "user_filter": len(p.UserFilter),
			"all_assets": p.AllAssets, "asset_filter": len(p.AssetFilter), "account_names": len(p.AccountNames),
			"managed_by": p.ManagedBy, "reference": p.Reference,
			"confirm_reviewers": len(p.ConfirmUsers) + len(p.ConfirmGroups), "confirm_minutes": p.ConfirmMinutes}),
	})
}

// CreateTx creates a policy in tx, a transaction scoped to org.
func CreateTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, in Input) (Policy, error) {
	return createTx(ctx, tx, org, in, "", "")
}

// createTx creates a policy, managed by module when it is not "".
func createTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, in Input, module, reference string) (Policy, error) {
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
	schedule, err := encodeSchedule(p.Schedule)
	if err != nil {
		return Policy{}, err
	}
	userFilter, assetFilter, err := filters(p)
	if err != nil {
		return Policy{}, err
	}
	id := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, `INSERT INTO access_policies (id, org_id, name, description, effect, status, protocols, source_cidrs,
			valid_from, valid_until, time_zone, schedule, actions, managed_by, reference, confirm_users, confirm_groups, confirm_minutes,
			priority, all_users, user_filter, all_assets, asset_filter, account_names, source_ranges)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::cidr[], $9, $10, $11, $12, $13, NULLIF($14, ''), NULLIF($15, ''), $16, $17, $18,
			$19, $20, $21, $22, $23, $24, $25)`,
		id, org, p.Name, p.Description, p.Effect, p.Status, p.Protocols, cidrStrings(p.SourceCIDRs),
		p.ValidFrom, p.ValidUntil, p.TimeZone, schedule, p.Actions, module, reference,
		p.ConfirmUsers, p.ConfirmGroups, p.ConfirmMinutes,
		p.Priority, p.AllUsers, userFilter, p.AllAssets, assetFilter, p.AccountNames, RangeStrings(p.SourceRanges)); err != nil {
		return Policy{}, mapError(err)
	}
	if err := writeMembers(ctx, tx, org, id, p); err != nil {
		return Policy{}, mapError(err)
	}
	if p, err = getPolicy(ctx, tx, org, id); err != nil {
		return Policy{}, mapError(err)
	}
	return p, changed(ctx, tx, org, "create", p)
}

// Get returns one policy of org.
func (s *Store) Get(ctx context.Context, org, id uuid.UUID) (Policy, error) {
	var p Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		p, err = getPolicy(ctx, tx, org, id)
		return err
	})
	return p, err
}

// List returns one page of the policies of org in creation order.
func (s *Store) List(ctx context.Context, org uuid.UUID, page iam.Page) ([]Policy, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var out []Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+policyColumns+" FROM access_policies p WHERE p.org_id = $1 AND p.id > $2 ORDER BY p.id LIMIT $3",
			org, page.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanPolicy)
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

// Replace replaces a policy, subjects and targets included. An empty
// Status keeps the current one.
func (s *Store) Replace(ctx context.Context, org, id uuid.UUID, in Input) (Policy, error) {
	p, err := in.normalize()
	if err != nil {
		return Policy{}, err
	}
	var out Policy
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var managed bool
		if err := tx.QueryRow(ctx, "SELECT status, managed_by IS NOT NULL FROM access_policies WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).
			Scan(&status, &managed); err != nil {
			return err
		}
		if managed {
			return ErrManaged
		}
		if p.Status == "" {
			p.Status = status
		}
		if err := checkReferences(ctx, tx, org, p); err != nil {
			return err
		}
		schedule, err := encodeSchedule(p.Schedule)
		if err != nil {
			return err
		}
		userFilter, assetFilter, err := filters(p)
		if err != nil {
			return err
		}
		// The actions are written here: a previous version, which does
		// not, gets the defaults of the effect (migration 0014).
		if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.policy_actions', 'on', true)"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE access_policies SET name = $3, description = $4, effect = $5, status = $6, protocols = $7,
				source_cidrs = $8::cidr[], valid_from = $9, valid_until = $10, time_zone = $11, schedule = $12, actions = $13, updated_at = $14,
				confirm_users = $15, confirm_groups = $16, confirm_minutes = $17,
				priority = $18, all_users = $19, user_filter = $20, all_assets = $21, asset_filter = $22, account_names = $23,
				source_ranges = $24
			WHERE org_id = $1 AND id = $2`,
			org, id, p.Name, p.Description, p.Effect, p.Status, p.Protocols, cidrStrings(p.SourceCIDRs),
			p.ValidFrom, p.ValidUntil, p.TimeZone, schedule, p.Actions, time.Now().UTC(),
			p.ConfirmUsers, p.ConfirmGroups, p.ConfirmMinutes,
			p.Priority, p.AllUsers, userFilter, p.AllAssets, assetFilter, p.AccountNames, RangeStrings(p.SourceRanges)); err != nil {
			return err
		}
		if err := writeMembers(ctx, tx, org, id, p); err != nil {
			return err
		}
		if out, err = getPolicy(ctx, tx, org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "update", out)
	})
	return out, err
}

// Delete deletes a policy.
func (s *Store) Delete(ctx context.Context, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		p, err := getPolicy(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM access_policies WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "delete", p)
	})
}

// RemoveUser takes user out of the direct subjects of a policy that no
// module manages, for an access recertification (ADR-0079). It returns
// iam.ErrNotFound when the policy is not in org, does not name user or is
// no longer an allow (nothing is granted to remove), and
// ErrManaged when a module granted it: such a grant only expires or is
// revoked by its module.
func (s *Store) RemoveUser(ctx context.Context, org, id, user uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var managed bool
		var effect string
		if err := tx.QueryRow(ctx, "SELECT managed_by IS NOT NULL, effect FROM access_policies WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).
			Scan(&managed, &effect); err != nil {
			return mapError(err)
		}
		if managed {
			return ErrManaged
		}
		// A policy turned into a deny since it was reviewed grants nothing
		// any more: removing its subject would lift a restriction.
		if effect != EffectAllow {
			return iam.ErrNotFound
		}
		tag, err := tx.Exec(ctx, "DELETE FROM access_policy_subjects WHERE org_id = $1 AND policy_id = $2 AND user_id = $3", org, id, user)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return iam.ErrNotFound
		}
		if _, err := tx.Exec(ctx, "UPDATE access_policies SET updated_at = now() WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		p, err := getPolicy(ctx, tx, org, id)
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
			Target: map[string]string{"access_policy_id": id.String(), "user_id": user.String()},
			Data: audit.Change("access_policy", "remove_user", id, map[string]any{
				"name": p.Name, "user_id": user.String(), "subjects": len(p.Users) + len(p.Groups)}),
		})
	})
}

// NormalizeConditions checks networks, a time zone and a schedule written
// as for an access policy and returns them in canonical form (sorted,
// masked networks; UTC for an empty zone). Used by the sign-in rules
// (ADR-0137).
func NormalizeConditions(cidrs []string, tz string, schedule []Window) ([]netip.Prefix, string, []Window, error) {
	c, err := NormalizeAllConditions(cidrs, nil, tz, schedule)
	return c.CIDRs, c.TimeZone, c.Schedule, err
}

// Conditions are networks, address ranges, a time zone and a schedule in
// canonical form.
type Conditions struct {
	CIDRs    []netip.Prefix
	Ranges   []Range
	TimeZone string
	Schedule []Window
}

// NormalizeAllConditions is NormalizeConditions with address ranges
// (ADR-0160): at most MaxCIDRs networks and ranges in all.
func NormalizeAllConditions(cidrs, ranges []string, tz string, schedule []Window) (Conditions, error) {
	p, err := Input{Name: "x", Effect: EffectAllow, Users: []uuid.UUID{uuid.New()}, Assets: []uuid.UUID{uuid.New()},
		SourceCIDRs: cidrs, SourceRanges: ranges, TimeZone: tz, Schedule: schedule}.normalize()
	if err != nil {
		return Conditions{}, err
	}
	return Conditions{CIDRs: p.SourceCIDRs, Ranges: p.SourceRanges, TimeZone: p.TimeZone, Schedule: p.Schedule}, nil
}

// EncodeSchedule is the stored (and API) form of a schedule.
func EncodeSchedule(ws []Window) ([]byte, error) { return encodeSchedule(ws) }

// DecodeSchedule reads a stored schedule.
func DecodeSchedule(b []byte) ([]Window, error) { return decodeSchedule(b) }
