// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Connection confirmations (ADR-0138). An allow policy may name reviewers:
// a connection it grants opens only once one of them confirms it. The
// console asks when the user opens a terminal, a desktop, the workbench,
// a launch code or a database token; the SSH gateway asks when a user
// signs in to an account directly. One confirmation opens one connection
// (a database token: every connection of the token), by the session that
// asked, within ConfirmationUse of its approval.

type confirmedKey struct{}

// WithConfirmed marks ctx as issuing for a launch code that was confirmed
// already (ADR-0138): the ticket or token it gives asks no other.
func WithConfirmed(ctx context.Context) context.Context {
	return context.WithValue(ctx, confirmedKey{}, true)
}

func preconfirmed(ctx context.Context) bool {
	v, _ := ctx.Value(confirmedKey{}).(bool)
	return v
}

type noWaitKey struct{}

// WithoutWaiting marks ctx as issuing where nobody waits for a
// confirmation (a launch code redeemed by a program): one that is needed
// refuses the ticket or token.
func WithoutWaiting(ctx context.Context) context.Context {
	return context.WithValue(ctx, noWaitKey{}, true)
}

func canWait(ctx context.Context) bool {
	v, _ := ctx.Value(noWaitKey{}).(bool)
	return !v
}

// ConnectionReviewEvent is audited when a confirmation is asked for, and
// when it is decided or expires (data.status).
const ConnectionReviewEvent = "bastionos.audit.session.connection_review/v1"

// ReasonConfirmationRequired refuses a connection that needs a
// confirmation where nobody can wait for one (an ad hoc command, a
// gateway that cannot hold a sign-in).
const ReasonConfirmationRequired = "confirmation_required"

// ConfirmationUse is how long an approval waits to be used.
const ConfirmationUse = 10 * time.Minute

// ConfirmationError means the connection waits for a reviewer: the
// caller follows Review and asks again once it is approved.
type ConfirmationError struct {
	Review    uuid.UUID
	Org       uuid.UUID
	ExpiresAt time.Time
}

func (e *ConfirmationError) Error() string { return "connection waits for a confirmation" }

// ConnReview is a connection waiting for, or given, a confirmation.
type ConnReview struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	User         uuid.UUID
	Username     string
	DisplayName  string
	Session      uuid.UUID
	Account      uuid.UUID
	AccountName  string
	AssetName    string
	Protocol     string
	Client       string
	Policies     []uuid.UUID
	ReviewUsers  []uuid.UUID
	ReviewGroups []uuid.UUID
	Status       string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	DecidedAt    *time.Time
	DecidedBy    *uuid.UUID
	DecidedName  string
	Comment      string
	UsedAt       *time.Time
	// MayDecide: the viewer may approve or deny it now.
	MayDecide bool
}

func (r ConnReview) status(now time.Time) string {
	if r.Status == ReviewPending && !now.Before(r.ExpiresAt) {
		return ReviewExpired
	}
	return r.Status
}

func (r ConnReview) mayDecide(user uuid.UUID, groups []uuid.UUID) bool {
	if user == r.User {
		return false // nobody confirms their own connection
	}
	return slices.Contains(r.ReviewUsers, user) || slices.ContainsFunc(groups, func(g uuid.UUID) bool { return slices.Contains(r.ReviewGroups, g) })
}

const connReviewColumns = `r.id, r.org_id, r.user_id, coalesce(u.username, ''), coalesce(u.display_name, ''), r.session_id, r.account_id,
	ac.username, a.name, r.protocol, r.client_address, r.policy_ids, r.review_users, r.review_groups, r.status,
	r.created_at, r.expires_at, r.decided_at, r.decided_by, coalesce(d.username, ''), r.comment, r.used_at`

const connReviewFrom = ` FROM connection_reviews r
	JOIN history_accounts ac ON ac.org_id = r.org_id AND ac.id = r.account_id
	JOIN history_assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
	LEFT JOIN users u ON u.id = r.user_id
	LEFT JOIN users d ON d.id = r.decided_by`

func scanConnReview(row pgx.CollectableRow) (ConnReview, error) {
	var r ConnReview
	err := row.Scan(&r.ID, &r.OrgID, &r.User, &r.Username, &r.DisplayName, &r.Session, &r.Account, &r.AccountName, &r.AssetName,
		&r.Protocol, &r.Client, &r.Policies, &r.ReviewUsers, &r.ReviewGroups, &r.Status,
		&r.CreatedAt, &r.ExpiresAt, &r.DecidedAt, &r.DecidedBy, &r.DecidedName, &r.Comment, &r.UsedAt)
	return r, err
}

func getConnReview(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, lock bool) (ConnReview, error) {
	q := "SELECT " + connReviewColumns + connReviewFrom + " WHERE r.org_id = $1 AND r.id = $2"
	if lock {
		q += " FOR UPDATE OF r"
	}
	rows, err := tx.Query(ctx, q, org, id)
	if err != nil {
		return ConnReview{}, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanConnReview)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnReview{}, ErrNotFound
	}
	return r, err
}

// confirmed decides whether a connection of user, in session, to account
// may open under decision d: true when d asks no confirmation, or when an
// approval of the session for the account waits to be used (it is used
// now). Otherwise a pending confirmation is asked for, or the one already
// asked returned, as a *ConfirmationError; when nobody can wait, the
// connection is refused (ReasonConfirmationRequired).
func (s *Service) confirmed(ctx context.Context, user iam.User, session, org, account uuid.UUID, protocol string, client netip.Addr,
	d access.Decision, canWait bool) error {
	c := d.Confirm
	if c == nil {
		return nil
	}
	if session == uuid.Nil {
		return &DeniedError{Reason: ReasonConfirmationRequired}
	}
	now := s.now().UTC()
	var waiting *ConfirmationError
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM connection_reviews
			WHERE org_id = $1 AND user_id = $2 AND session_id = $3 AND account_id = $4 AND protocol = $6 AND status = 'approved'
			AND used_at IS NULL AND decided_at > $5 ORDER BY decided_at LIMIT 1 FOR UPDATE SKIP LOCKED`,
			org, user.ID, session, account, now.Add(-ConfirmationUse), protocol).Scan(&id)
		if err == nil {
			_, err = tx.Exec(ctx, "UPDATE connection_reviews SET used_at = $3 WHERE org_id = $1 AND id = $2", org, id, now)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !canWait {
			return &DeniedError{Reason: ReasonConfirmationRequired}
		}
		// One pending confirmation per session, account and protocol: an
		// approval for one protocol never opens another. Asking again
		// follows it.
		var expires time.Time
		err = tx.QueryRow(ctx, `SELECT id, expires_at FROM connection_reviews
			WHERE org_id = $1 AND user_id = $2 AND session_id = $3 AND account_id = $4 AND protocol = $6 AND status = 'pending'
			AND expires_at > $5 ORDER BY created_at DESC LIMIT 1`, org, user.ID, session, account, now, protocol).Scan(&id, &expires)
		if err == nil {
			waiting = &ConfirmationError{Review: id, Org: org, ExpiresAt: expires}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		id = uuid.Must(uuid.NewV7())
		expires = now.Add(time.Duration(c.Minutes) * time.Minute)
		if _, err := tx.Exec(ctx, `INSERT INTO connection_reviews (id, org_id, user_id, session_id, account_id, protocol, client_address,
				policy_ids, review_users, review_groups, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			id, org, user.ID, session, account, protocol, addr(client), c.Policies, c.Users, c.Groups, now, expires); err != nil {
			return err
		}
		r, err := getConnReview(ctx, tx, org, id, false)
		if err != nil {
			return err
		}
		waiting = &ConfirmationError{Review: id, Org: org, ExpiresAt: expires}
		return audit.Append(ctx, tx, connReviewEvent(r, ReviewPending, nil, ""))
	})
	if err != nil {
		return err
	}
	if waiting != nil {
		return waiting
	}
	return nil
}

// connReviewEvent is the audit event of r reaching status.
func connReviewEvent(r ConnReview, status string, by *iam.User, comment string) audit.Event {
	actor := audit.Actor{Type: audit.ActorUser, ID: r.User.String(), Display: r.Username}
	policies := make([]string, len(r.Policies))
	for i, p := range r.Policies {
		policies[i] = p.String()
	}
	ev := audit.Event{Schema: ConnectionReviewEvent, Org: r.OrgID, Actor: &actor, SessionID: sessionID(r.Session),
		Target:  map[string]string{"account_id": r.Account.String(), "protocol": r.Protocol},
		Outcome: audit.Success,
		Data: map[string]any{"review_id": r.ID.String(), "status": status, "policy_ids": policies, "source_ip": r.Client,
			"expires_at": r.ExpiresAt.Format(time.RFC3339)}}
	if status == ReviewDenied || status == ReviewExpired {
		ev.Outcome = audit.Failure
	}
	if by != nil {
		// The reviewer acted; the user who asked is the subject.
		a := audit.UserActor(by.ID, by.Username)
		ev.Actor = &a
		ev.Data["requester_id"] = r.User.String()
	}
	if comment != "" {
		ev.Data["comment"] = comment
	}
	return ev
}

func (s *Service) closeConnReview(ctx context.Context, tx pgx.Tx, r ConnReview, status string, by *iam.User, comment string) error {
	var decidedBy *uuid.UUID
	if by != nil {
		decidedBy = &by.ID
	}
	if _, err := tx.Exec(ctx, `UPDATE connection_reviews SET status = $3, decided_at = $4, decided_by = $5, comment = $6
		WHERE org_id = $1 AND id = $2`, r.OrgID, r.ID, status, s.now().UTC(), decidedBy, comment); err != nil {
		return err
	}
	return audit.Append(ctx, tx, connReviewEvent(r, status, by, comment))
}

// DecideConnReview approves or denies a pending confirmation as by, one of
// its reviewers. A denial needs a comment.
func (s *Service) DecideConnReview(ctx context.Context, org, id uuid.UUID, by iam.User, approve bool, comment string) (ConnReview, error) {
	if !ValidReviewComment(comment) || (!approve && strings.TrimSpace(comment) == "") {
		return ConnReview{}, ErrCommandInvalid
	}
	var out ConnReview
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		r, err := getConnReview(ctx, tx, org, id, true)
		if err != nil {
			return err
		}
		groups, member, err := memberGroups(ctx, tx, org, by.ID)
		if err != nil {
			return err
		}
		if !member || !r.mayDecide(by.ID, groups) {
			return ErrNotReviewer
		}
		if r.status(s.now()) != ReviewPending {
			return ErrReviewDecided
		}
		status := ReviewDenied
		if approve {
			status = ReviewApproved
		}
		if err := s.closeConnReview(ctx, tx, r, status, &by, strings.TrimSpace(comment)); err != nil {
			return err
		}
		out, err = getConnReview(ctx, tx, org, id, false)
		return err
	})
	return out, err
}

// expireConnReview records that a pending confirmation ran out of time.
func (s *Service) expireConnReview(ctx context.Context, org, id uuid.UUID) error {
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		r, err := getConnReview(ctx, tx, org, id, true)
		if err != nil {
			return err
		}
		if r.Status != ReviewPending || r.status(s.now()) != ReviewExpired {
			return nil
		}
		return s.closeConnReview(ctx, tx, r, ReviewExpired, nil, "")
	})
}

// GetConnReview returns one confirmation as viewer sees it.
func (s *Service) GetConnReview(ctx context.Context, org, viewer, id uuid.UUID) (ConnReview, []uuid.UUID, error) {
	var r ConnReview
	var groups []uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		if r, err = getConnReview(ctx, tx, org, id, false); err != nil {
			return err
		}
		groups, _, err = memberGroups(ctx, tx, org, viewer)
		return err
	})
	if err != nil {
		return ConnReview{}, nil, err
	}
	r.Status = r.status(s.now())
	r.MayDecide = r.Status == ReviewPending && r.mayDecide(viewer, groups)
	return r, groups, nil
}

// Reviewer reports whether user is named by r, directly or through one of
// groups.
func (r ConnReview) Reviewer(user uuid.UUID, groups []uuid.UUID) bool {
	return slices.Contains(r.ReviewUsers, user) || slices.ContainsFunc(groups, func(g uuid.UUID) bool { return slices.Contains(r.ReviewGroups, g) })
}

// WaitConnReview returns the confirmation id that user's session asked
// for, waiting at most wait for it to be decided. A confirmation found
// expired is recorded so.
func (s *Service) WaitConnReview(ctx context.Context, org, user, session, id uuid.UUID, wait time.Duration) (ConnReview, error) {
	deadline := s.now().Add(wait)
	for {
		var r ConnReview
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			var err error
			r, err = getConnReview(ctx, tx, org, id, false)
			return err
		})
		if err != nil {
			return ConnReview{}, err
		}
		if r.User != user || r.Session != session {
			return ConnReview{}, ErrNotFound
		}
		now := s.now()
		if st := r.status(now); st != ReviewPending {
			if st == ReviewExpired && r.Status == ReviewPending {
				if err := s.expireConnReview(ctx, org, id); err != nil {
					return ConnReview{}, err
				}
			}
			r.Status = st
			return r, nil
		}
		if !now.Before(deadline) {
			return r, nil
		}
		pause := min(time.Second, deadline.Sub(now), r.ExpiresAt.Sub(now))
		select {
		case <-ctx.Done():
			return ConnReview{}, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// ConnReviews returns one page of confirmations, newest first, as viewer
// sees them; within, when not nil, keeps those of these users.
func (s *Service) ConnReviews(ctx context.Context, org, viewer uuid.UUID, view ReviewView, status string, within []uuid.UUID,
	page iam.Page) ([]ConnReview, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 200)
	var out []ConnReview
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		groups, _, err := memberGroups(ctx, tx, org, viewer)
		if err != nil {
			return err
		}
		now := s.now()
		where := []string{"r.org_id = $1"}
		args := []any{org, limit + 1}
		arg := func(v any) string {
			args = append(args, v)
			return "$" + strconv.Itoa(len(args))
		}
		at := ""
		nowArg := func() string {
			if at == "" {
				at = arg(now)
			}
			return at
		}
		switch view {
		case ViewToReview:
			where = append(where, "r.status = 'pending' AND r.expires_at > "+nowArg(), "r.user_id <> "+arg(viewer),
				"("+arg(viewer)+" = ANY(r.review_users) OR r.review_groups && "+arg(groups)+"::uuid[])")
		case ViewMine:
			where = append(where, "r.user_id = "+arg(viewer))
		}
		if within != nil {
			where = append(where, "r.user_id = ANY("+arg(within)+"::uuid[])")
		}
		switch status {
		case "":
		case ReviewPending:
			where = append(where, "r.status = 'pending' AND r.expires_at > "+nowArg())
		case ReviewExpired:
			where = append(where, "(r.status = 'expired' OR (r.status = 'pending' AND r.expires_at <= "+nowArg()+"))")
		default:
			where = append(where, "r.status = "+arg(status))
		}
		if page.After != uuid.Nil {
			where = append(where, "(r.created_at, r.id) < (SELECT created_at, id FROM connection_reviews WHERE org_id = $1 AND id = "+arg(page.After)+")")
		}
		rows, err := tx.Query(ctx, "SELECT "+connReviewColumns+connReviewFrom+" WHERE "+strings.Join(where, " AND ")+ // #nosec G202 -- constant conditions, values bound by arg()
			" ORDER BY r.created_at DESC, r.id DESC LIMIT $2", args...)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, scanConnReview); err != nil {
			return err
		}
		for i := range out {
			out[i].Status = out[i].status(now)
			out[i].MayDecide = out[i].Status == ReviewPending && out[i].mayDecide(viewer, groups)
		}
		return nil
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

// ExpireConnReviews records the pending confirmations past their end, at
// most 500, and returns how many.
func (s *Service) ExpireConnReviews(ctx context.Context) (int, error) {
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	now := s.now()
	n := 0
	for _, org := range orgs {
		var due []uuid.UUID
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM connection_reviews WHERE org_id = $1 AND status = 'pending' AND expires_at <= $2
				ORDER BY expires_at LIMIT $3`, org, now, 500-n)
			if err != nil {
				return err
			}
			due, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			return err
		}); err != nil {
			return n, err
		}
		for _, id := range due {
			if err := s.expireConnReview(ctx, org, id); err != nil {
				return n, err
			}
			n++
		}
		if n >= 500 {
			break
		}
	}
	return n, nil
}

// ExpireConnReviewsEvery records expired confirmations every minute.
func (s *Service) ExpireConnReviewsEvery(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		started := time.Now()
		n, err := s.ExpireConnReviews(ctx)
		s.Tasks.Done(ctx, tasks.ConnectionReviews, started, n, err)
		if err != nil && ctx.Err() == nil {
			log(ctx, "expiring connection confirmations failed", "error", err.Error())
		}
	}
}
