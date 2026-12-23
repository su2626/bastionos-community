// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package signin

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Sign-in reviews (ADR-0137 §5). A review rule holds a sign-in until one
// of its reviewers confirms it: the session waits in the state approval
// and reaches nothing until the review is approved. Denied or expired, it
// never does.

// ReviewEvent is audited when a review is asked for, and when it is
// decided or expires (data.status).
const ReviewEvent = "bastionos.audit.auth.sign_in_review/v1"

// Review statuses.
const (
	ReviewPending  = "pending"
	ReviewApproved = "approved"
	ReviewDenied   = "denied"
	ReviewExpired  = "expired"
	// ReviewNotified is a sign-in let through by a notify rule and told
	// to its reviewers (ADR-0160): nobody decides it.
	ReviewNotified = "notified"
)

// Review views.
const (
	ViewToReview = "to_review"
	ViewMine     = "mine"
	ViewAll      = "all"
	// ViewNotices lists the sign-ins told to the viewer (ADR-0160).
	ViewNotices = "notices"
)

// Review errors.
var (
	ErrDecided     = errors.New("sign-in review already decided")
	ErrNotReviewer = errors.New("not a reviewer of this sign-in")
)

// Review is a sign-in held for a reviewer.
type Review struct {
	ID            uuid.UUID
	User          uuid.UUID
	Username      string
	DisplayName   string
	RuleID        uuid.UUID
	RuleName      string
	Reviewers     []uuid.UUID
	Client        string
	ClientAddress string
	UserAgent     string
	Method        string
	Status        string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	DecidedAt     *time.Time
	DecidedBy     *uuid.UUID
	DecidedName   string
	Comment       string
	// MayDecide: the viewer may approve or deny it now.
	MayDecide bool
}

// StatusAt is r's status at now: a pending review past its end has
// expired.
func (r Review) StatusAt(now time.Time) string {
	if r.Status == ReviewPending && !now.Before(r.ExpiresAt) {
		return ReviewExpired
	}
	return r.Status
}

// ValidReviewStatus reports whether s narrows a list ("" for none).
func ValidReviewStatus(s string) bool {
	switch s {
	case "", ReviewPending, ReviewApproved, ReviewDenied, ReviewExpired, ReviewNotified:
		return true
	}
	return false
}

const reviewColumns = `r.id, r.user_id, coalesce(u.username, ''), coalesce(u.display_name, ''), r.rule_id, r.rule_name, r.reviewers,
	r.client, r.client_address, r.user_agent, r.method, r.status, r.created_at, r.expires_at, r.decided_at, r.decided_by,
	coalesce(d.username, ''), r.comment`

const reviewFrom = ` FROM sign_in_reviews r LEFT JOIN users u ON u.id = r.user_id LEFT JOIN users d ON d.id = r.decided_by`

func scanReview(row pgx.CollectableRow) (Review, error) {
	var r Review
	err := row.Scan(&r.ID, &r.User, &r.Username, &r.DisplayName, &r.RuleID, &r.RuleName, &r.Reviewers, &r.Client, &r.ClientAddress,
		&r.UserAgent, &r.Method, &r.Status, &r.CreatedAt, &r.ExpiresAt, &r.DecidedAt, &r.DecidedBy, &r.DecidedName, &r.Comment)
	return r, err
}

func getReview(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock bool) (Review, error) {
	q := "SELECT " + reviewColumns + reviewFrom + " WHERE r.id = $1"
	if lock {
		q += " FOR UPDATE OF r"
	}
	rows, err := tx.Query(ctx, q, id)
	if err != nil {
		return Review{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanReview)
}

// Held is a sign-in to hold for a review.
type Held struct {
	User          iam.User
	Client        string
	ClientAddress string
	UserAgent     string
	// Method is how the first factor was given (local, ldap, oidc…).
	Method string
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utfStart(s[n]) {
		n--
	}
	return s[:n]
}

func utfStart(b byte) bool { return b&0xC0 != 0x80 }

// OpenReview holds h for rule's reviewers, in tx (the transaction that
// opens the session waiting for it), and audits it. It returns the
// review's ID, which the session names.
func (s *Store) OpenReview(ctx context.Context, tx pgx.Tx, rule *Rule, h Held) (uuid.UUID, error) {
	if rule == nil || rule.Action != ActionReview || len(rule.Reviewers) == 0 {
		return uuid.Nil, ErrInvalid
	}
	now := s.now().UTC()
	id := uuid.Must(uuid.NewV7())
	expires := now.Add(time.Duration(rule.ReviewMinutes) * time.Minute)
	if _, err := tx.Exec(ctx, `INSERT INTO sign_in_reviews (id, user_id, rule_id, rule_name, reviewers, client, client_address, user_agent,
			method, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		id, h.User.ID, rule.ID, rule.Name, rule.Reviewers, h.Client, truncate(h.ClientAddress, 64), truncate(h.UserAgent, 512),
		truncate(h.Method, 32), now, expires); err != nil {
		return uuid.Nil, err
	}
	actor := audit.UserActor(h.User.ID, h.User.Username)
	reviewers := make([]string, len(rule.Reviewers))
	for i, r := range rule.Reviewers {
		reviewers[i] = r.String()
	}
	if err := audit.Append(ctx, tx, audit.Event{Schema: ReviewEvent, Org: store.SystemOrgID, Actor: &actor,
		Target: map[string]string{"user_id": h.User.ID.String()}, Outcome: audit.Success,
		Data: map[string]any{"review_id": id.String(), "status": ReviewPending, "rule_id": rule.ID.String(), "rule_name": rule.Name,
			"reviewers": reviewers, "client": h.Client, "source_ip": h.ClientAddress, "method": h.Method,
			"expires_at": expires.Format(time.RFC3339)}}); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// Notify records that rule let h through and tells its reviewers
// (ADR-0160): a review in status notified, which the reviewers find in
// their notices, and an audit event.
func (s *Store) Notify(ctx context.Context, rule *Rule, h Held) error {
	if rule == nil || rule.Action != ActionNotify || len(rule.Reviewers) == 0 {
		return ErrInvalid
	}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		now := s.now().UTC()
		id := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO sign_in_reviews (id, user_id, rule_id, rule_name, reviewers, client, client_address, user_agent,
				method, created_at, expires_at, status, decided_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'notified', $10)`,
			id, h.User.ID, rule.ID, rule.Name, rule.Reviewers, h.Client, truncate(h.ClientAddress, 64), truncate(h.UserAgent, 512),
			truncate(h.Method, 32), now, now.Add(time.Minute)); err != nil {
			return err
		}
		actor := audit.UserActor(h.User.ID, h.User.Username)
		reviewers := make([]string, len(rule.Reviewers))
		for i, r := range rule.Reviewers {
			reviewers[i] = r.String()
		}
		return audit.Append(ctx, tx, audit.Event{Schema: ReviewEvent, Org: store.SystemOrgID, Actor: &actor,
			Target: map[string]string{"user_id": h.User.ID.String()}, Outcome: audit.Success,
			Data: map[string]any{"review_id": id.String(), "status": ReviewNotified, "rule_id": rule.ID.String(), "rule_name": rule.Name,
				"reviewers": reviewers, "client": h.Client, "source_ip": h.ClientAddress, "method": h.Method}})
	})
	return mapError(err)
}

// GetReview returns a review, its status as of now. viewer, when not
// uuid.Nil, gets MayDecide.
func (s *Store) GetReview(ctx context.Context, id, viewer uuid.UUID) (Review, error) {
	var r Review
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		r, err = getReview(ctx, tx, id, false)
		return err
	})
	if err != nil {
		return Review{}, mapError(err)
	}
	now := s.now()
	r.Status = r.StatusAt(now)
	r.MayDecide = r.Status == ReviewPending && r.mayDecide(viewer)
	return r, nil
}

// mayDecide reports whether user is one of r's reviewers, never the user
// signing in.
func (r Review) mayDecide(user uuid.UUID) bool {
	return user != uuid.Nil && user != r.User && slices.Contains(r.Reviewers, user)
}

// ListReviews returns up to limit reviews, newest first, older than before
// (uuid.Nil: from the newest): those waiting on viewer (to_review, pending
// only), viewer's own (mine), or all. next is the cursor of the next page.
func (s *Store) ListReviews(ctx context.Context, viewer uuid.UUID, view, status string, limit int, before uuid.UUID) ([]Review, uuid.UUID, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	now := s.now().UTC()
	// $2 and $3 are named in every query, so that their types are known.
	where := []string{"($1 = '00000000-0000-0000-0000-000000000000'::uuid OR r.id < $1)", "$2::uuid IS NOT NULL", "$3::timestamptz IS NOT NULL"}
	args := []any{before, viewer, now}
	switch view {
	case ViewToReview, "":
		where = append(where, "$2 = ANY(r.reviewers)", "r.user_id <> $2", "r.status = 'pending'", "r.expires_at > $3")
	case ViewMine:
		where = append(where, "r.user_id = $2")
	case ViewNotices:
		where = append(where, "$2 = ANY(r.reviewers)", "r.status = 'notified'")
	case ViewAll:
	default:
		return nil, uuid.Nil, ErrInvalid
	}
	switch status {
	case "":
	case ReviewPending:
		where = append(where, "r.status = 'pending'", "r.expires_at > $3")
	case ReviewExpired:
		where = append(where, "(r.status = 'expired' OR (r.status = 'pending' AND r.expires_at <= $3))")
	case ReviewApproved, ReviewDenied, ReviewNotified:
		args = append(args, status)
		where = append(where, "r.status = $4")
	default:
		return nil, uuid.Nil, ErrInvalid
	}
	args = append(args, limit+1)
	q := "SELECT " + reviewColumns + reviewFrom + " WHERE " + strings.Join(where, " AND ") + // #nosec G202 -- constant clauses, values bound
		" ORDER BY r.id DESC LIMIT $" + strconv.Itoa(len(args))
	var out []Review
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanReview)
		return err
	})
	if err != nil {
		return nil, uuid.Nil, mapError(err)
	}
	next := uuid.Nil
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	for i := range out {
		out[i].Status = out[i].StatusAt(now)
		out[i].MayDecide = out[i].Status == ReviewPending && out[i].mayDecide(viewer)
	}
	return out, next, nil
}

func validComment(c string) bool {
	return len([]rune(c)) <= 1000 && !strings.ContainsFunc(c, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' })
}

// DecideReview approves or denies a review, by one of its reviewers
// (ErrNotReviewer otherwise, and always for the user signing in). A denial
// needs a comment. A review decided or past its end is ErrDecided.
func (s *Store) DecideReview(ctx context.Context, id uuid.UUID, by iam.User, approve bool, comment string) (Review, error) {
	comment = strings.TrimSpace(comment)
	if !validComment(comment) || (!approve && comment == "") {
		return Review{}, ErrInvalid
	}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		r, err := getReview(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if by.Status != iam.StatusActive || !r.mayDecide(by.ID) {
			return ErrNotReviewer
		}
		if r.StatusAt(s.now()) != ReviewPending {
			return ErrDecided
		}
		status := ReviewDenied
		if approve {
			status = ReviewApproved
		}
		return s.closeReview(ctx, tx, r, status, &by, comment)
	})
	if errors.Is(err, ErrDecided) {
		// Past its end and not recorded yet: record the expiry.
		if xerr := s.expire(ctx, id); xerr != nil {
			return Review{}, xerr
		}
	}
	if err != nil {
		return Review{}, mapError(err)
	}
	return s.GetReview(ctx, id, by.ID)
}

// closeReview records r's end and audits it.
func (s *Store) closeReview(ctx context.Context, tx pgx.Tx, r Review, status string, by *iam.User, comment string) error {
	var decidedBy *uuid.UUID
	if by != nil {
		decidedBy = &by.ID
	}
	now := s.now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE sign_in_reviews SET status = $2, decided_at = $3, decided_by = $4, comment = $5 WHERE id = $1`,
		r.ID, status, now, decidedBy, comment); err != nil {
		return err
	}
	actor := audit.Actor{Type: audit.ActorSystem, Display: "controlplane"}
	if by != nil {
		actor = audit.UserActor(by.ID, by.Username)
	}
	outcome := audit.Success
	if status != ReviewApproved {
		outcome = audit.Failure
	}
	data := map[string]any{"review_id": r.ID.String(), "status": status, "rule_id": r.RuleID.String(), "rule_name": r.RuleName,
		"requester_id": r.User.String(), "client": r.Client, "source_ip": r.ClientAddress}
	if comment != "" {
		data["comment"] = comment
	}
	return audit.Append(ctx, tx, audit.Event{Schema: ReviewEvent, Org: store.SystemOrgID, Actor: &actor,
		Target: map[string]string{"user_id": r.User.String()}, Outcome: outcome, Data: data})
}

// expire records that a pending review ran out of time.
func (s *Store) expire(ctx context.Context, id uuid.UUID) error {
	return mapError(s.db.InSystem(ctx, func(tx pgx.Tx) error {
		r, err := getReview(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if r.Status != ReviewPending || r.StatusAt(s.now()) != ReviewExpired {
			return nil
		}
		return s.closeReview(ctx, tx, r, ReviewExpired, nil, "")
	}))
}

// Wait returns the review, waiting at most wait for it to be decided. A
// review found expired is recorded so.
func (s *Store) Wait(ctx context.Context, id uuid.UUID, wait time.Duration) (Review, error) {
	deadline := s.now().Add(wait)
	for {
		r, err := s.GetReview(ctx, id, uuid.Nil)
		if err != nil {
			return Review{}, err
		}
		now := s.now()
		if r.Status != ReviewPending {
			if r.Status == ReviewExpired {
				if err := s.expire(ctx, id); err != nil {
					return Review{}, err
				}
			}
			return r, nil
		}
		if !now.Before(deadline) {
			return r, nil
		}
		pause := min(time.Second, deadline.Sub(now), r.ExpiresAt.Sub(now))
		select {
		case <-ctx.Done():
			return Review{}, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// ExpireDue records the end of every pending review past its end, so that
// the audit trail says it expired even when nobody waited for it.
func (s *Store) ExpireDue(ctx context.Context) (int, error) {
	var ids []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM sign_in_reviews WHERE status = 'pending' AND expires_at <= $1 ORDER BY expires_at LIMIT 500",
			s.now().UTC())
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, mapError(err)
	}
	for _, id := range ids {
		if err := s.expire(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// ExpireDueEvery records expired reviews every minute, so that one nobody
// waited for still ends.
func (s *Store) ExpireDueEvery(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		started := time.Now()
		n, err := s.ExpireDue(ctx)
		s.Tasks.Done(ctx, tasks.SignInReviews, started, n, err)
		if err != nil && ctx.Err() == nil {
			log(ctx, "expiring sign-in reviews failed", "error", err.Error())
		}
	}
}
