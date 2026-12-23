// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package signin holds the sign-in rules (ADR-0137): installation-wide
// rules on the sign-in itself, deciding from which networks, at which
// hours and with which client a user may sign in, and whether a reviewer
// must confirm the sign-in first.
//
// The active rules are tried in priority order; the first whose subjects
// and conditions match decides; none allows. Rules are global (like users
// and sessions) and changed by the installation's administrators; every
// change is audited in the system organization.
package signin

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Actions of a rule.
const (
	ActionAllow  = "allow"
	ActionDeny   = "deny"
	ActionReview = "review"
	// ActionNotify lets the sign-in through and tells the rule's
	// reviewers (ADR-0160).
	ActionNotify = "notify"
)

// Clients a sign-in comes from.
const (
	ClientConsole = "console" // the web console (and single sign-on)
	ClientSSH     = "ssh"     // an SSH client through the gateway
)

// Limits, matching the API contract and the database.
const (
	MaxSubjects      = 100
	MaxReviewers     = 50
	MaxCIDRs         = 50
	MaxWindows       = 84
	MinPriority      = 1
	MaxPriority      = 1000
	DefaultPriority  = 50
	DefaultReviewMin = 5
	MaxReviewMin     = 30
)

// Errors.
var (
	ErrNotFound = iam.ErrNotFound
	ErrInvalid  = iam.ErrInvalid
	ErrConflict = iam.ErrConflict
	// ErrLockout refuses a change of the rules that would refuse the
	// sign-in of the administrator making it (ADR-0137 §7).
	ErrLockout = errors.New("the change would refuse your own sign-in")
	// ErrStale: the rule changed since it was read (version).
	ErrStale = errors.New("the rule changed meanwhile")
)

// Rule is a sign-in rule.
type Rule struct {
	ID          uuid.UUID
	Name        string
	Description string
	Status      string
	Priority    int
	AllUsers    bool
	Users       []uuid.UUID
	Groups      []uuid.UUID
	// UserFilter names the users by attributes (ADR-0160).
	UserFilter    access.Filter
	Clients       []string // empty: every client
	SourceCIDRs   []netip.Prefix
	SourceRanges  []access.Range
	TimeZone      string
	Schedule      []access.Window // empty: any time
	Action        string
	Reviewers     []uuid.UUID
	ReviewMinutes int
	Version       int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Input is a rule as written by an administrator. An empty Status is
// active; a zero Priority is DefaultPriority; a zero ReviewMinutes is
// DefaultReviewMin; an empty TimeZone is UTC.
type Input struct {
	Name, Description, Status string
	Priority                  int
	AllUsers                  bool
	Users, Groups             []uuid.UUID
	UserFilter                access.Filter
	Clients                   []string
	SourceCIDRs               []string
	SourceRanges              []string
	TimeZone                  string
	Schedule                  []access.Window
	Action                    string
	Reviewers                 []uuid.UUID
	ReviewMinutes             int
}

func validName(s string) bool {
	if s == "" || len([]rune(s)) > 128 || s != strings.TrimSpace(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

func sortedIDs(ids []uuid.UUID) ([]uuid.UUID, bool) {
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

// normalize checks in and returns the rule it describes, in canonical form.
func (in Input) normalize() (Rule, error) {
	r := Rule{
		Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Status: in.Status,
		Priority: in.Priority, AllUsers: in.AllUsers, Action: in.Action, ReviewMinutes: in.ReviewMinutes,
	}
	if r.Status == "" {
		r.Status = iam.StatusActive
	}
	if r.Priority == 0 {
		r.Priority = DefaultPriority
	}
	if r.ReviewMinutes == 0 {
		r.ReviewMinutes = DefaultReviewMin
	}
	var ok1, ok2, ok3 bool
	r.Users, ok1 = sortedIDs(in.Users)
	r.Groups, ok2 = sortedIDs(in.Groups)
	r.Reviewers, ok3 = sortedIDs(in.Reviewers)
	if r.AllUsers {
		r.Users, r.Groups = []uuid.UUID{}, []uuid.UUID{}
	}
	var ferr error
	if r.UserFilter, ferr = access.NormalizeFilter(in.UserFilter, access.UserAttrs); ferr != nil {
		return Rule{}, ErrInvalid
	}
	forms := 0
	for _, used := range []bool{r.AllUsers, len(r.UserFilter) > 0, len(r.Users)+len(r.Groups) > 0} {
		if used {
			forms++
		}
	}
	switch {
	case !ok1, !ok2, !ok3, !validName(r.Name), len([]rune(r.Description)) > 1000,
		r.Status != iam.StatusActive && r.Status != iam.StatusDisabled,
		r.Priority < MinPriority, r.Priority > MaxPriority,
		r.Action != ActionAllow && r.Action != ActionDeny && r.Action != ActionReview && r.Action != ActionNotify,
		forms != 1, len(r.Users) > MaxSubjects, len(r.Groups) > MaxSubjects,
		(r.Action == ActionReview || r.Action == ActionNotify) != (len(r.Reviewers) > 0), len(r.Reviewers) > MaxReviewers,
		r.ReviewMinutes < 1, r.ReviewMinutes > MaxReviewMin,
		len(in.SourceCIDRs)+len(in.SourceRanges) > MaxCIDRs, len(in.Schedule) > MaxWindows, len(in.Clients) > 2:
		return Rule{}, ErrInvalid
	}
	if r.Action != ActionReview {
		r.ReviewMinutes = DefaultReviewMin
	}
	r.Clients = []string{}
	for _, c := range in.Clients {
		if (c != ClientConsole && c != ClientSSH) || slices.Contains(r.Clients, c) {
			return Rule{}, ErrInvalid
		}
		r.Clients = append(r.Clients, c)
	}
	slices.Sort(r.Clients)
	c, err := access.NormalizeAllConditions(in.SourceCIDRs, in.SourceRanges, in.TimeZone, in.Schedule)
	if err != nil {
		return Rule{}, ErrInvalid
	}
	r.SourceCIDRs, r.SourceRanges, r.TimeZone, r.Schedule = c.CIDRs, c.Ranges, c.TimeZone, c.Schedule
	return r, nil
}

// Request is a sign-in to decide.
type Request struct {
	User uuid.UUID
	// Groups maps the groups the user belongs to (in every organization)
	// to whether each is active.
	Groups map[uuid.UUID]bool
	// Attrs and AttrsAll are the user's attributes for the user filters
	// (ADR-0160): with the names of their active groups, of every group.
	Attrs, AttrsAll access.Attrs
	Client          string
	// SourceIP is the client address; the zero value means unknown.
	SourceIP netip.Addr
	At       time.Time
}

// Decision is what the rules decide for a sign-in.
type Decision struct {
	// Action is allow, deny, review or notify.
	Action string
	// Rule is the rule that decided, nil when none matched (allow).
	Rule *Rule
}

// Evaluate decides req against rules: the first active rule, in priority
// order, whose subjects and conditions match decides; none allows. Where a
// condition cannot be evaluated (an unknown address or time zone), an
// allow or a review does not match and a deny does: uncertainty never
// opens a session without the restriction meant for it.
func Evaluate(rules []Rule, req Request) Decision {
	ordered := slices.Clone(rules)
	slices.SortStableFunc(ordered, func(a, b Rule) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return slices.Compare(a.ID[:], b.ID[:])
	})
	for i := range ordered {
		r := &ordered[i]
		if r.Status == iam.StatusActive && r.matches(req) {
			return Decision{Action: r.Action, Rule: r}
		}
	}
	return Decision{Action: ActionAllow}
}

func (r *Rule) matches(req Request) bool {
	restrict := r.Action != ActionAllow // a deny or a review
	subject := r.AllUsers || slices.Contains(r.Users, req.User)
	for _, g := range r.Groups {
		if active, member := req.Groups[g]; member && (active || restrict) {
			subject = true
		}
	}
	if len(r.UserFilter) > 0 {
		attrs := req.Attrs
		if restrict {
			attrs = req.AttrsAll
		}
		subject = attrs != nil && r.UserFilter.Match(attrs)
	}
	if !subject {
		return false
	}
	if len(r.Clients) > 0 && !slices.Contains(r.Clients, req.Client) {
		return false
	}
	if len(r.SourceCIDRs)+len(r.SourceRanges) > 0 {
		if !req.SourceIP.IsValid() {
			if r.Action != ActionDeny {
				return false
			}
		} else if !access.FromAddress(r.SourceCIDRs, r.SourceRanges, req.SourceIP) {
			return false
		}
	}
	if len(r.Schedule) > 0 {
		in, ok := access.InSchedule(r.Schedule, r.TimeZone, req.At)
		if !ok {
			return r.Action == ActionDeny
		}
		if !in {
			return false
		}
	}
	return true
}

// Store is the sign-in rule repository.
type Store struct {
	db  *store.DB
	iam *iam.Store
	// Off ignores the rules (BASTION_SIGN_IN_RULES=off, ADR-0137 §7):
	// every sign-in is allowed, as without rules.
	Off bool
	// Tasks records the passes of the review expiry (ADR-0128).
	Tasks *tasks.Recorder
	now   func() time.Time
}

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db, iam: iam.New(db), now: time.Now} }

// SetNow replaces the clock, for tests.
func (s *Store) SetNow(now func() time.Time) { s.now = now }

// resource names the rules in their admin.change events.
const resource = "sign_in_rule"

// mapError converts PostgreSQL errors, never quoting their messages.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return ErrConflict
		case "23514", "22001", "22P02", "23503":
			return ErrInvalid
		}
		return fmt.Errorf("database error %s", pg.Code)
	}
	return err
}

const ruleColumns = `id, name, description, status, priority, all_users, users, groups, clients, source_cidrs::text[], time_zone,
	schedule, action, reviewers, review_minutes, version, created_at, updated_at, user_filter, source_ranges`

func scanRule(row pgx.CollectableRow) (Rule, error) {
	var r Rule
	var cidrs, ranges []string
	var schedule, filter []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Status, &r.Priority, &r.AllUsers, &r.Users, &r.Groups, &r.Clients, &cidrs,
		&r.TimeZone, &schedule, &r.Action, &r.Reviewers, &r.ReviewMinutes, &r.Version, &r.CreatedAt, &r.UpdatedAt,
		&filter, &ranges); err != nil {
		return Rule{}, err
	}
	var ferr error
	if r.UserFilter, ferr = access.DecodeFilter(filter); ferr != nil {
		return Rule{}, ferr
	}
	if r.SourceRanges, ferr = access.ParseRanges(ranges); ferr != nil {
		return Rule{}, ferr
	}
	r.SourceCIDRs = make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return Rule{}, err
		}
		r.SourceCIDRs = append(r.SourceCIDRs, p)
	}
	var err error
	r.Schedule, err = access.DecodeSchedule(schedule)
	return r, err
}

func listTx(ctx context.Context, tx pgx.Tx, activeOnly bool) ([]Rule, error) {
	q := "SELECT " + ruleColumns + " FROM sign_in_rules"
	if activeOnly {
		q += " WHERE status = 'active'"
	}
	rows, err := tx.Query(ctx, q+" ORDER BY priority, created_at, id")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRule)
}

// List returns every rule, in the order they are tried.
func (s *Store) List(ctx context.Context) ([]Rule, error) {
	var out []Rule
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = listTx(ctx, tx, false)
		return err
	})
	return out, mapError(err)
}

// Get returns one rule.
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Rule, error) {
	var out Rule
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+ruleColumns+" FROM sign_in_rules WHERE id = $1", id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectExactlyOneRow(rows, scanRule)
		return err
	})
	return out, mapError(err)
}

// checkReferences checks that the users, reviewers and groups exist:
// users (global) in tx, groups in any organization.
func (s *Store) checkReferences(ctx context.Context, tx pgx.Tx, r Rule) error {
	ids := append(slices.Clone(r.Users), r.Reviewers...)
	if len(ids) > 0 {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(DISTINCT id) FROM users WHERE id = ANY($1)", ids).Scan(&n); err != nil {
			return err
		}
		distinct := map[uuid.UUID]bool{}
		for _, id := range ids {
			distinct[id] = true
		}
		if n != len(distinct) {
			return ErrInvalid
		}
	}
	if len(r.Groups) == 0 {
		return nil
	}
	found, err := groupNamesTx(ctx, tx, r.Groups)
	if err != nil {
		return err
	}
	if len(found) != len(r.Groups) {
		return ErrInvalid
	}
	return nil
}

// GroupName is a group of some organization, for display.
type GroupName struct {
	Name    string
	OrgName string
}

// GroupNames returns the names of the groups found among ids, in every
// organization.
func (s *Store) GroupNames(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]GroupName, error) {
	var out map[uuid.UUID]GroupName
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = groupNamesTx(ctx, tx, ids)
		return err
	})
	return out, mapError(err)
}

// inEachOrg runs fn in tx scoped to each of orgs in turn, then gives tx
// back its system scope. Everything happens on tx's own connection, so a
// pool of one connection is enough (BASTION_DATABASE_MAX_CONNS=1).
func inEachOrg(ctx context.Context, tx pgx.Tx, orgs []uuid.UUID, fn func(org uuid.UUID) error) (err error) {
	defer func() {
		if _, rerr := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', '', true)"); err == nil {
			err = rerr
		}
	}()
	for _, org := range orgs {
		if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", org.String()); err != nil {
			return err
		}
		if err := fn(org); err != nil {
			return err
		}
	}
	return nil
}

func groupNamesTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]GroupName, error) {
	out := map[uuid.UUID]GroupName{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, "SELECT id, display_name FROM organizations ORDER BY id LIMIT 10000")
	if err != nil {
		return nil, err
	}
	type org struct {
		id   uuid.UUID
		name string
	}
	orgs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
		var o org
		return o, r.Scan(&o.id, &o.name)
	})
	if err != nil {
		return nil, err
	}
	names := map[uuid.UUID]string{}
	ids2 := make([]uuid.UUID, 0, len(orgs))
	for _, o := range orgs {
		names[o.id] = o.name
		ids2 = append(ids2, o.id)
	}
	err = inEachOrg(ctx, tx, ids2, func(o uuid.UUID) error {
		rows, err := tx.Query(ctx, "SELECT id, name FROM groups WHERE org_id = $1 AND id = ANY($2)", o, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			out[id] = GroupName{Name: name, OrgName: names[o]}
		}
		return rows.Err()
	})
	return out, err
}

// userGroupsTx returns the groups user belongs to in every organization
// they are a member of, with whether each is active.
func userGroupsTx(ctx context.Context, tx pgx.Tx, user uuid.UUID) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	rows, err := tx.Query(ctx, "SELECT bastionos_user_organizations($1)", user)
	if err != nil {
		return nil, err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	err = inEachOrg(ctx, tx, orgs, func(org uuid.UUID) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT g.id, g.status = 'active' FROM group_members m
			JOIN groups g ON g.org_id = m.org_id AND g.id = m.group_id WHERE m.org_id = $1 AND m.user_id = $2`, org, user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var active bool
			if err := rows.Scan(&id, &active); err != nil {
				return err
			}
			out[id] = active
		}
		return rows.Err()
	})
	return out, err
}

// Self is the sign-in of the administrator changing the rules, which a
// change may not refuse (ADR-0137 §7).
type Self struct {
	User     uuid.UUID
	Client   string
	SourceIP netip.Addr
}

// request builds the Request of user's sign-in at at with rules, loading
// their groups in tx only when a rule names groups.
func request(ctx context.Context, tx pgx.Tx, rules []Rule, user uuid.UUID, client string, ip netip.Addr, at time.Time) (Request, error) {
	req := Request{User: user, Client: client, SourceIP: ip, At: at, Groups: map[uuid.UUID]bool{}}
	filters := slices.ContainsFunc(rules, func(r Rule) bool { return len(r.UserFilter) > 0 })
	if filters || slices.ContainsFunc(rules, func(r Rule) bool { return len(r.Groups) > 0 }) {
		var err error
		if req.Groups, err = userGroupsTx(ctx, tx, user); err != nil {
			return Request{}, err
		}
	}
	if filters {
		var username, display, email string
		if err := tx.QueryRow(ctx, "SELECT username, display_name, coalesce(email, '') FROM users WHERE id = $1", user).
			Scan(&username, &display, &email); err != nil {
			return Request{}, err
		}
		ids := make([]uuid.UUID, 0, len(req.Groups))
		for g := range req.Groups {
			ids = append(ids, g)
		}
		names, err := groupNamesTx(ctx, tx, ids)
		if err != nil {
			return Request{}, err
		}
		var active, all []string
		for id, on := range req.Groups {
			n, ok := names[id]
			if !ok {
				continue
			}
			all = append(all, n.Name)
			if on {
				active = append(active, n.Name)
			}
		}
		slices.Sort(active)
		slices.Sort(all)
		attrs := func(groups []string) access.Attrs {
			a := access.Attrs{access.AttrUsername: {username}, access.AttrDisplayName: {display}, access.AttrGroup: groups}
			if email != "" {
				a[access.AttrEmail] = []string{email}
			}
			return a
		}
		req.Attrs, req.AttrsAll = attrs(active), attrs(all)
	}
	return req, nil
}

// Decide is what the active rules decide for user signing in now from ip
// with client. With Off, every sign-in is allowed.
func (s *Store) Decide(ctx context.Context, user uuid.UUID, client string, ip netip.Addr) (Decision, error) {
	if s == nil || s.Off {
		return Decision{Action: ActionAllow}, nil
	}
	return s.decide(ctx, true, user, client, ip, s.now())
}

// Check is what the active rules decide for user signing in at at from ip
// with client, without signing anyone in (ADR-0137 §8).
func (s *Store) Check(ctx context.Context, user uuid.UUID, client string, ip netip.Addr, at time.Time) (Decision, error) {
	return s.decide(ctx, false, user, client, ip, at)
}

func (s *Store) decide(ctx context.Context, activeOnly bool, user uuid.UUID, client string, ip netip.Addr, at time.Time) (Decision, error) {
	d := Decision{Action: ActionAllow}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rules, err := listTx(ctx, tx, activeOnly)
		if err != nil || len(rules) == 0 {
			return err
		}
		req, err := request(ctx, tx, rules, user, client, ip, at)
		if err != nil {
			return err
		}
		d = Evaluate(rules, req)
		return nil
	})
	if err != nil {
		return Decision{}, mapError(err)
	}
	return d, nil
}

// write applies change to the rules in one transaction, refusing it when
// the resulting rules would deny self, and audits it.
func (s *Store) write(ctx context.Context, by iam.User, self Self, action string, id uuid.UUID,
	change func(tx pgx.Tx) (map[string]any, error)) error {
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// One change of the rules at a time: the lockout check reads the
		// whole set.
		if _, err := tx.Exec(ctx, "LOCK TABLE sign_in_rules IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		extra, err := change(tx)
		if err != nil {
			return err
		}
		rules, err := listTx(ctx, tx, true)
		if err != nil {
			return err
		}
		req, err := request(ctx, tx, rules, self.User, self.Client, self.SourceIP, s.now())
		if err != nil {
			return err
		}
		if Evaluate(rules, req).Action == ActionDeny && !s.Off {
			return ErrLockout
		}
		actor := audit.UserActor(by.ID, by.Username)
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: store.SystemOrgID, Actor: &actor,
			Target: map[string]string{"sign_in_rule_id": id.String()}, Outcome: audit.Success,
			Data: audit.Change(resource, action, id, extra)})
	})
	return mapError(err)
}

// Create adds a rule.
func (s *Store) Create(ctx context.Context, in Input, by iam.User, self Self) (Rule, error) {
	r, err := in.normalize()
	if err != nil {
		return Rule{}, err
	}
	id := uuid.Must(uuid.NewV7())
	now := s.now().UTC()
	err = s.write(ctx, by, self, "create", id, func(tx pgx.Tx) (map[string]any, error) {
		if err := s.checkReferences(ctx, tx, r); err != nil {
			return nil, err
		}
		schedule, err := access.EncodeSchedule(r.Schedule)
		if err != nil {
			return nil, err
		}
		filter, err := access.EncodeFilter(r.UserFilter)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sign_in_rules (id, name, description, status, priority, all_users, users, groups, clients,
				source_cidrs, time_zone, schedule, action, reviewers, review_minutes, created_at, updated_at, user_filter, source_ranges)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::cidr[], $11, $12, $13, $14, $15, $16, $16, $17, $18)`,
			id, r.Name, r.Description, r.Status, r.Priority, r.AllUsers, r.Users, r.Groups, r.Clients, cidrStrings(r.SourceCIDRs),
			r.TimeZone, schedule, r.Action, r.Reviewers, r.ReviewMinutes, now, filter, access.RangeStrings(r.SourceRanges)); err != nil {
			return nil, err
		}
		return map[string]any{"name": r.Name, "rule_action": r.Action, "priority": r.Priority}, nil
	})
	if err != nil {
		return Rule{}, err
	}
	return s.Get(ctx, id)
}

// Update replaces a rule. version, when not zero, must be the rule's
// current version (ErrStale otherwise).
func (s *Store) Update(ctx context.Context, id uuid.UUID, version int, in Input, by iam.User, self Self) (Rule, error) {
	r, err := in.normalize()
	if err != nil {
		return Rule{}, err
	}
	err = s.write(ctx, by, self, "update", id, func(tx pgx.Tx) (map[string]any, error) {
		var current int
		if err := tx.QueryRow(ctx, "SELECT version FROM sign_in_rules WHERE id = $1 FOR UPDATE", id).Scan(&current); err != nil {
			return nil, err
		}
		if version != 0 && version != current {
			return nil, ErrStale
		}
		if err := s.checkReferences(ctx, tx, r); err != nil {
			return nil, err
		}
		schedule, err := access.EncodeSchedule(r.Schedule)
		if err != nil {
			return nil, err
		}
		filter, err := access.EncodeFilter(r.UserFilter)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE sign_in_rules SET name = $2, description = $3, status = $4, priority = $5, all_users = $6,
				users = $7, groups = $8, clients = $9, source_cidrs = $10::cidr[], time_zone = $11, schedule = $12, action = $13,
				reviewers = $14, review_minutes = $15, version = version + 1, updated_at = $16, user_filter = $17, source_ranges = $18
			WHERE id = $1`,
			id, r.Name, r.Description, r.Status, r.Priority, r.AllUsers, r.Users, r.Groups, r.Clients, cidrStrings(r.SourceCIDRs),
			r.TimeZone, schedule, r.Action, r.Reviewers, r.ReviewMinutes, s.now().UTC(), filter, access.RangeStrings(r.SourceRanges)); err != nil {
			return nil, err
		}
		return map[string]any{"name": r.Name, "rule_action": r.Action, "priority": r.Priority, "status": r.Status}, nil
	})
	if err != nil {
		return Rule{}, err
	}
	return s.Get(ctx, id)
}

// Delete removes a rule. Reviews keep its name.
func (s *Store) Delete(ctx context.Context, id uuid.UUID, by iam.User, self Self) error {
	return s.write(ctx, by, self, "delete", id, func(tx pgx.Tx) (map[string]any, error) {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM sign_in_rules WHERE id = $1 RETURNING name", id).Scan(&name); err != nil {
			return nil, err
		}
		return map[string]any{"name": name}, nil
	})
}

func cidrStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}
