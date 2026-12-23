// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Events: what an organization can be told by e-mail.
const (
	// Security, to the administrators by default.
	EventCommandDenied      = "command_denied"
	EventCommandAlert       = "command_alert"
	EventSessionTerminated  = "session_terminated"
	EventLoginFailures      = "login_failures"
	EventPanic              = "panic"
	EventAuditExportFailing = "audit_export_failing"
	// Requests to decide, to their reviewers by default.
	EventCommandReview    = "command_review_pending"
	EventConnectionReview = "connection_review_pending"
	EventAccessRequest    = "access_request_created"
	// The person's own access, to them by default.
	EventReviewDecided = "review_decided"
	EventAccessGranted = "access_granted"
	EventAccessDenied  = "access_denied"
	EventAccessEnding  = "access_ending"
	EventAccessExpired = "access_expired"
)

// Groups of events, as the console shows them.
const (
	GroupSecurity  = "security"
	GroupApprovals = "approvals"
	GroupUser      = "user"
)

// Event describes an event and who it may go to.
type Event struct {
	Key   string
	Group string
	// Subject: the event concerns a person, who may be told.
	Subject bool
	// Reviewers: the event has reviewers, who may be told.
	Reviewers bool
}

var catalog = []Event{
	{EventCommandDenied, GroupSecurity, false, false},
	{EventCommandAlert, GroupSecurity, false, false},
	{EventSessionTerminated, GroupSecurity, true, false},
	{EventLoginFailures, GroupSecurity, false, false},
	{EventPanic, GroupSecurity, false, false},
	{EventAuditExportFailing, GroupSecurity, false, false},
	{EventCommandReview, GroupApprovals, false, true},
	{EventConnectionReview, GroupApprovals, false, true},
	{EventAccessRequest, GroupApprovals, false, false},
	{EventReviewDecided, GroupUser, true, false},
	{EventAccessGranted, GroupUser, true, false},
	{EventAccessDenied, GroupUser, true, false},
	{EventAccessEnding, GroupUser, true, false},
	{EventAccessExpired, GroupUser, true, false},
}

// Events lists the events in the order the console shows them.
func Events() []Event { return slices.Clone(catalog) }

func eventOf(key string) (Event, bool) {
	i := slices.IndexFunc(catalog, func(e Event) bool { return e.Key == key })
	if i < 0 {
		return Event{}, false
	}
	return catalog[i], true
}

// Bounds, matching the migration and the contract.
const (
	MaxUsers     = 50
	MaxGroups    = 50
	MaxAddresses = 20
)

// ErrInvalidRule is an unknown event, a recipient the event cannot have,
// or a list out of bounds.
var ErrInvalidRule = errors.New("mailnotify: invalid rule")

// Rule says who an organization tells of an event.
type Rule struct {
	Event       string
	Enabled     bool
	ToSubject   bool
	ToReviewers bool
	ToAdmins    bool
	Users       []uuid.UUID
	Groups      []uuid.UUID
	Addresses   []string
	// Custom: changed from the default.
	Custom    bool
	UpdatedAt *time.Time
}

// Default is the rule of an event nobody changed: on, to the person
// concerned, else to the reviewers, else to the administrators.
func Default(key string) Rule {
	e, _ := eventOf(key)
	r := Rule{Event: key, Enabled: true, Users: []uuid.UUID{}, Groups: []uuid.UUID{}, Addresses: []string{}}
	switch {
	case e.Group == GroupUser:
		r.ToSubject = true
	case e.Reviewers:
		r.ToReviewers = true
	default:
		r.ToAdmins = true
	}
	return r
}

// Rules returns org's rule of every event.
func (s *Service) Rules(ctx context.Context, org uuid.UUID) ([]Rule, error) {
	var out []Rule
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		out, err = rulesTx(ctx, tx, org)
		return err
	})
	return out, err
}

func rulesTx(ctx context.Context, tx pgx.Tx, org uuid.UUID) ([]Rule, error) {
	rows, err := tx.Query(ctx, `SELECT event, enabled, to_subject, to_reviewers, to_admins, users, groups, addresses, updated_at
		FROM notification_rules WHERE org_id = $1`, org)
	if err != nil {
		return nil, err
	}
	stored, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rule, error) {
		var x Rule
		var at time.Time
		err := r.Scan(&x.Event, &x.Enabled, &x.ToSubject, &x.ToReviewers, &x.ToAdmins, &x.Users, &x.Groups, &x.Addresses, &at)
		x.Custom, x.UpdatedAt = true, &at
		return x, err
	})
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(catalog))
	for _, e := range catalog {
		i := slices.IndexFunc(stored, func(r Rule) bool { return r.Event == e.Key })
		if i < 0 {
			out = append(out, Default(e.Key))
			continue
		}
		out = append(out, stored[i])
	}
	return out, nil
}

// validate checks a rule against its event and org's members and groups.
func validate(ctx context.Context, tx pgx.Tx, org uuid.UUID, r *Rule) error {
	e, ok := eventOf(r.Event)
	if !ok || (r.ToSubject && !e.Subject) || (r.ToReviewers && !e.Reviewers) ||
		len(r.Users) > MaxUsers || len(r.Groups) > MaxGroups || len(r.Addresses) > MaxAddresses {
		return ErrInvalidRule
	}
	r.Users = uniq(r.Users)
	r.Groups = uniq(r.Groups)
	addrs := make([]string, 0, len(r.Addresses))
	for _, a := range r.Addresses {
		a = strings.ToLower(strings.TrimSpace(a))
		if !ValidAddress(a) {
			return ErrInvalidRule
		}
		if !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	r.Addresses = addrs
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM org_members WHERE org_id = $1 AND user_id = ANY($2)", org, r.Users).Scan(&n); err != nil {
		return err
	}
	if n != len(r.Users) {
		return ErrInvalidRule
	}
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM groups WHERE org_id = $1 AND id = ANY($2)", org, r.Groups).Scan(&n); err != nil {
		return err
	}
	if n != len(r.Groups) {
		return ErrInvalidRule
	}
	return nil
}

func uniq(ids []uuid.UUID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// SetRule changes org's rule of an event; by is the administrator. The
// change is audited.
func (s *Service) SetRule(ctx context.Context, org uuid.UUID, r Rule, by iam.User) (Rule, error) {
	if r.Users == nil {
		r.Users = []uuid.UUID{}
	}
	if r.Groups == nil {
		r.Groups = []uuid.UUID{}
	}
	if r.Addresses == nil {
		r.Addresses = []string{}
	}
	var out Rule
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := validate(ctx, tx, org, &r); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO notification_rules (org_id, event, enabled, to_subject, to_reviewers, to_admins,
				users, groups, addresses, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (org_id, event) DO UPDATE SET enabled = EXCLUDED.enabled, to_subject = EXCLUDED.to_subject,
				to_reviewers = EXCLUDED.to_reviewers, to_admins = EXCLUDED.to_admins, users = EXCLUDED.users,
				groups = EXCLUDED.groups, addresses = EXCLUDED.addresses, updated_by = EXCLUDED.updated_by,
				updated_at = EXCLUDED.updated_at`,
			org, r.Event, r.Enabled, r.ToSubject, r.ToReviewers, r.ToAdmins, r.Users, r.Groups, r.Addresses, by.ID, s.now()); err != nil {
			return err
		}
		if err := s.auditRule(ctx, tx, org, r.Event, "update", by, map[string]any{"enabled": r.Enabled, "to_subject": r.ToSubject,
			"to_reviewers": r.ToReviewers, "to_admins": r.ToAdmins, "users": len(r.Users), "groups": len(r.Groups),
			"addresses": len(r.Addresses)}); err != nil {
			return err
		}
		rules, err := rulesTx(ctx, tx, org)
		if err != nil {
			return err
		}
		out = rules[slices.IndexFunc(rules, func(x Rule) bool { return x.Event == r.Event })]
		return nil
	})
	return out, err
}

// ResetRule puts org's rule of an event back to its default.
func (s *Service) ResetRule(ctx context.Context, org uuid.UUID, event string, by iam.User) (Rule, error) {
	if _, ok := eventOf(event); !ok {
		return Rule{}, ErrInvalidRule
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM notification_rules WHERE org_id = $1 AND event = $2", org, event)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.auditRule(ctx, tx, org, event, "reset", by, nil)
	})
	return Default(event), err
}

func (s *Service) auditRule(ctx context.Context, tx pgx.Tx, org uuid.UUID, event, action string, by iam.User, extra map[string]any) error {
	actor := audit.UserActor(by.ID, by.Username)
	return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Actor: &actor, Outcome: audit.Success,
		Target: map[string]string{"notification_event": event},
		Data:   audit.Change("notification_rule", action, event, extra)})
}
