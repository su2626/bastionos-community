// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Command reviews (ADR-0076). A command policy whose action is review
// holds the SSH commands it matches: the gateway asks for a review and
// waits, and the command runs only once one of the policy's reviewers
// approves it in time. Denied, expired or unanswered, it never runs.

// CommandReviewEvent is audited when a review is asked for, and when it
// is decided or expires (data.status).
const CommandReviewEvent = "bastionos.audit.session.command_review/v1"

// Review statuses.
const (
	ReviewPending  = "pending"
	ReviewApproved = "approved"
	ReviewDenied   = "denied"
	ReviewExpired  = "expired"
)

// Review errors.
var (
	// ErrReviewUnavailable: the policy no longer holds commands for a
	// review (deleted, changed or disabled): the gateway refuses the
	// command.
	ErrReviewUnavailable = errors.New("command review unavailable")
	// ErrReviewDecided: the review is no longer pending.
	ErrReviewDecided = errors.New("command review already decided")
	// ErrNotReviewer: the caller may not decide this review.
	ErrNotReviewer = errors.New("not a reviewer of this command")
)

// ReviewRequest is what the gateway asks to have reviewed.
type ReviewRequest struct {
	Channel  int
	Source   string
	Command  string
	Redacted bool
	Policy   PolicyRef
	// TypedBy are the invitees of a shared connection who typed in the
	// line; like the connection's user, they may not approve it.
	TypedBy []uuid.UUID
}

// Review is a command held for a review.
type Review struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	Connection   uuid.UUID
	Channel      int
	Source       string
	Command      string
	Redacted     bool
	User         uuid.UUID
	Username     string
	TypedBy      []uuid.UUID
	AssetName    string
	Account      string
	Policy       PolicyRef
	ReviewUsers  []uuid.UUID
	ReviewGroups []uuid.UUID
	Status       string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	DecidedAt    *time.Time
	DecidedBy    *uuid.UUID
	DecidedName  string
	Comment      string
	// MayDecide: the viewer may approve or deny it now.
	MayDecide bool
}

// ValidReviewStatus reports whether s narrows a list of reviews ("" for
// none).
func ValidReviewStatus(s string) bool {
	switch s {
	case "", ReviewPending, ReviewApproved, ReviewDenied, ReviewExpired:
		return true
	}
	return false
}

// status is r's status at now: a pending review past its end has expired.
func (r Review) status(now time.Time) string {
	if r.Status == ReviewPending && !now.Before(r.ExpiresAt) {
		return ReviewExpired
	}
	return r.Status
}

const reviewColumns = `r.id, r.org_id, r.connection_id, r.channel, r.source, r.command, r.redacted, r.user_id, coalesce(u.username, ''), r.typed_by,
	a.name, ac.username, r.policy_id, r.policy_name, r.policy_version, r.review_users, r.review_groups, r.status,
	r.created_at, r.expires_at, r.decided_at, r.decided_by, coalesce(d.username, ''), r.comment`

const reviewFrom = ` FROM command_reviews r
	JOIN connections c ON c.org_id = r.org_id AND c.id = r.connection_id
	JOIN assets a ON a.org_id = c.org_id AND a.id = c.asset_id
	JOIN accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id
	LEFT JOIN users u ON u.id = r.user_id
	LEFT JOIN users d ON d.id = r.decided_by`

func scanReview(row pgx.CollectableRow) (Review, error) {
	var r Review
	r.Policy.Action = cmdpolicy.ActionReview
	err := row.Scan(&r.ID, &r.OrgID, &r.Connection, &r.Channel, &r.Source, &r.Command, &r.Redacted, &r.User, &r.Username, &r.TypedBy,
		&r.AssetName, &r.Account, &r.Policy.ID, &r.Policy.Name, &r.Policy.Version, &r.ReviewUsers, &r.ReviewGroups, &r.Status,
		&r.CreatedAt, &r.ExpiresAt, &r.DecidedAt, &r.DecidedBy, &r.DecidedName, &r.Comment)
	return r, err
}

func getReview(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, lock bool) (Review, error) {
	q := "SELECT " + reviewColumns + reviewFrom + " WHERE r.org_id = $1 AND r.id = $2"
	if lock {
		q += " FOR UPDATE OF r"
	}
	rows, err := tx.Query(ctx, q, org, id)
	if err != nil {
		return Review{}, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanReview)
	if errors.Is(err, pgx.ErrNoRows) {
		return Review{}, ErrNotFound
	}
	return r, err
}

func (r ReviewRequest) valid() bool {
	return r.Channel >= 1 && r.Channel <= 10000 && (r.Source == SourceExec || r.Source == SourceTerminal) &&
		r.Command != "" && len(r.Command) <= MaxCommandBytes && utf8.ValidString(r.Command) && !strings.ContainsRune(r.Command, 0) &&
		r.Policy.ID != uuid.Nil && r.Policy.Version >= 1 &&
		len(r.TypedBy) <= MaxTypedBy && (len(r.TypedBy) == 0 || r.Source == SourceTerminal) && !slices.Contains(r.TypedBy, uuid.Nil)
}

// RequestReview holds a command of a connection the gateway holds for a
// review by the reviewers its policy names now. The policy must still be
// an active review policy, at the version the gateway applied, or the
// command is refused (ErrReviewUnavailable).
func (s *Service) RequestReview(ctx context.Context, org, id uuid.UUID, gateway string, req ReviewRequest) (Review, error) {
	if !req.valid() {
		return Review{}, ErrCommandInvalid
	}
	var out Review
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.startedAt == nil || c.status != "active" {
			return ErrState
		}
		if len(req.TypedBy) > 0 {
			// Only invitees of this connection can have typed in it.
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT user_id) FROM connection_shares
				WHERE org_id = $1 AND connection_id = $2 AND user_id = ANY($3)`, org, id, req.TypedBy).Scan(&n); err != nil {
				return err
			}
			if n != len(req.TypedBy) {
				return ErrCommandInvalid
			}
		}
		var name, action, status string
		var users, groups []uuid.UUID
		var minutes, version int
		err = tx.QueryRow(ctx, `SELECT name, action, status, review_users, review_groups, review_minutes, version FROM command_policies
			WHERE org_id = $1 AND id = $2`, org, req.Policy.ID).Scan(&name, &action, &status, &users, &groups, &minutes, &version)
		// A policy changed since the gateway read it may match other
		// commands than the one it applied: the command is refused.
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (action != cmdpolicy.ActionReview || status != "active" || version != req.Policy.Version)) {
			return ErrReviewUnavailable
		} else if err != nil {
			return err
		}
		now := s.now().UTC()
		rid := uuid.Must(uuid.NewV7())
		typists := req.TypedBy
		if typists == nil {
			typists = []uuid.UUID{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO command_reviews (id, org_id, connection_id, channel, source, command, redacted, user_id,
				typed_by, policy_id, policy_name, policy_version, review_users, review_groups, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			rid, org, id, req.Channel, req.Source, req.Command, req.Redacted, c.user, typists, req.Policy.ID, req.Policy.Name, req.Policy.Version,
			users, groups, now, now.Add(time.Duration(minutes)*time.Minute)); err != nil {
			return err
		}
		if out, err = getReview(ctx, tx, org, rid, false); err != nil {
			return err
		}
		data := map[string]any{
			"review_id": rid.String(), "status": ReviewPending, "channel": req.Channel, "source": req.Source, "command": req.Command,
			"policy_id": req.Policy.ID.String(), "policy_name": req.Policy.Name, "policy_version": req.Policy.Version,
			"expires_at": out.ExpiresAt.Format(time.RFC3339)}
		if len(req.TypedBy) > 0 {
			ids := make([]string, len(req.TypedBy))
			for i, u := range req.TypedBy {
				ids[i] = u.String()
			}
			data["typed_by"] = ids
		}
		return audit.Append(ctx, tx, s.sessionEvent(ctx, tx, CommandReviewEvent, org, id, c, audit.Success, data))
	})
	return out, err
}

// ReviewStatus is the status of a review of a connection the gateway
// holds, waiting at most wait for it to be decided. A review found
// expired is recorded so.
func (s *Service) ReviewStatus(ctx context.Context, org, id uuid.UUID, gateway string, review uuid.UUID, wait time.Duration) (Review, error) {
	deadline := s.now().Add(wait)
	for {
		var r Review
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			var gw string
			if err := tx.QueryRow(ctx, "SELECT gateway FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&gw); err != nil || gw != gateway {
				return ErrState
			}
			var err error
			if r, err = getReview(ctx, tx, org, review, false); err != nil {
				return err
			}
			if r.Connection != id {
				return ErrNotFound
			}
			return nil
		})
		if err != nil {
			return Review{}, err
		}
		now := s.now()
		if st := r.status(now); st != ReviewPending {
			if st == ReviewExpired && r.Status == ReviewPending {
				if err := s.expireReview(ctx, org, review); err != nil {
					return Review{}, err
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
			return Review{}, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// expireReview records that a pending review ran out of time.
func (s *Service) expireReview(ctx context.Context, org, review uuid.UUID) error {
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		r, err := getReview(ctx, tx, org, review, true)
		if err != nil {
			return err
		}
		if r.Status != ReviewPending || r.status(s.now()) != ReviewExpired {
			return nil // decided meanwhile, or recorded already
		}
		return s.closeReview(ctx, tx, r, ReviewExpired, nil, "")
	})
}

// closeReview records r's end and audits it.
func (s *Service) closeReview(ctx context.Context, tx pgx.Tx, r Review, status string, by *iam.User, comment string) error {
	ev, err := s.reviewClosed(ctx, tx, r, status, by, comment)
	if err != nil {
		return err
	}
	return audit.Append(ctx, tx, ev)
}

// reviewClosed records r's end and returns its audit event.
func (s *Service) reviewClosed(ctx context.Context, tx pgx.Tx, r Review, status string, by *iam.User, comment string) (audit.Event, error) {
	var decidedBy *uuid.UUID
	if by != nil {
		decidedBy = &by.ID
	}
	now := s.now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE command_reviews SET status = $3, decided_at = $4, decided_by = $5, comment = $6
		WHERE org_id = $1 AND id = $2`, r.OrgID, r.ID, status, now, decidedBy, comment); err != nil {
		return audit.Event{}, err
	}
	var c conn
	if err := tx.QueryRow(ctx, "SELECT user_id, asset_id, account_id, protocol FROM connections WHERE org_id = $1 AND id = $2",
		r.OrgID, r.Connection).Scan(&c.user, &c.asset, &c.account, &c.protocol); err != nil {
		return audit.Event{}, err
	}
	ev := s.sessionEvent(ctx, tx, CommandReviewEvent, r.OrgID, r.Connection, c, audit.Success, map[string]any{
		"review_id": r.ID.String(), "status": status, "command": r.Command,
		"policy_id": r.Policy.ID.String(), "policy_name": r.Policy.Name, "policy_version": r.Policy.Version})
	if status != ReviewApproved {
		ev.Outcome = audit.Failure
	}
	if by != nil {
		// The reviewer acted; the connection's user is the subject.
		actor := audit.UserActor(by.ID, by.Username)
		ev.Actor = &actor
		ev.Data["requester_id"] = r.User.String()
	}
	if comment != "" {
		ev.Data["comment"] = comment
	}
	return ev, nil
}

// mayDecide reports whether user, a member of groups, may decide r: one
// of its reviewers, never the connection's own user.
func (r Review) mayDecide(user uuid.UUID, groups []uuid.UUID) bool {
	if user == r.User || slices.Contains(r.TypedBy, user) {
		return false // nobody approves a command they typed
	}
	return slices.Contains(r.ReviewUsers, user) || slices.ContainsFunc(groups, func(g uuid.UUID) bool { return slices.Contains(r.ReviewGroups, g) })
}

// memberGroups returns the active groups of an active member, and
// whether they are one.
func memberGroups(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) ([]uuid.UUID, bool, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT u.status FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND m.user_id = $2`, org, user).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	if status != iam.StatusActive {
		return nil, false, nil
	}
	rows, err := tx.Query(ctx, `SELECT g.id FROM group_members gm JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id
		WHERE gm.org_id = $1 AND gm.user_id = $2 AND g.status = 'active'`, org, user)
	if err != nil {
		return nil, false, err
	}
	groups, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	return groups, true, err
}

// ValidReviewComment reports whether a reviewer's comment can be kept: at
// most 1,000 characters of text. A denial needs one.
func ValidReviewComment(c string) bool {
	return utf8.ValidString(c) && utf8.RuneCountInString(strings.TrimSpace(c)) <= 1000 && !strings.ContainsRune(c, 0)
}

// DecideReview approves or denies a pending review as user, one of its
// reviewers.
func (s *Service) DecideReview(ctx context.Context, org, review uuid.UUID, by iam.User, approve bool, comment string) (Review, error) {
	if !ValidReviewComment(comment) || (!approve && strings.TrimSpace(comment) == "") {
		return Review{}, ErrCommandInvalid
	}
	user := by.ID
	var out Review
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		r, err := getReview(ctx, tx, org, review, true)
		if err != nil {
			return err
		}
		groups, member, err := memberGroups(ctx, tx, org, user)
		if err != nil {
			return err
		}
		if !member || !r.mayDecide(user, groups) {
			return ErrNotReviewer
		}
		if r.status(s.now()) != ReviewPending {
			return ErrReviewDecided
		}
		status := ReviewDenied
		if approve {
			status = ReviewApproved
		}
		if err := s.closeReview(ctx, tx, r, status, &by, strings.TrimSpace(comment)); err != nil {
			return err
		}
		out, err = getReview(ctx, tx, org, review, false)
		return err
	})
	return out, err
}

// ReviewView selects reviews.
type ReviewView string

// Views of the reviews.
const (
	// ViewToReview: the pending reviews the viewer may decide.
	ViewToReview ReviewView = "to_review"
	// ViewMine: the reviews of the viewer's own commands.
	ViewMine ReviewView = "mine"
	// ViewAll: every review (sessions:read).
	ViewAll ReviewView = "all"
)

// Reviews returns one page of reviews, newest first, as viewer sees them.
// status narrows them ("" for all); within, when not nil, keeps the
// reviews of these users' commands (the supervision scope of ViewAll).
func (s *Service) Reviews(ctx context.Context, org, viewer uuid.UUID, view ReviewView, status string, within []uuid.UUID,
	page iam.Page) ([]Review, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 200)
	var out []Review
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
			where = append(where, "(r.created_at, r.id) < (SELECT created_at, id FROM command_reviews WHERE org_id = $1 AND id = "+arg(page.After)+")")
		}
		rows, err := tx.Query(ctx, "SELECT "+reviewColumns+reviewFrom+" WHERE "+strings.Join(where, " AND ")+ // #nosec G202 -- constant conditions, values bound by arg()
			" ORDER BY r.created_at DESC, r.id DESC LIMIT $2", args...)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, scanReview); err != nil {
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

// GetReview returns one review as viewer sees it.
func (s *Service) GetReview(ctx context.Context, org, viewer, id uuid.UUID) (Review, []uuid.UUID, error) {
	var r Review
	var groups []uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		if r, err = getReview(ctx, tx, org, id, false); err != nil {
			return err
		}
		groups, _, err = memberGroups(ctx, tx, org, viewer)
		return err
	})
	if err != nil {
		return Review{}, nil, err
	}
	r.Status = r.status(s.now())
	r.MayDecide = r.Status == ReviewPending && r.mayDecide(viewer, groups)
	return r, groups, nil
}

// Reviewer reports whether user is named by r, directly or through one
// of groups (whether or not they may decide it now).
func (r Review) Reviewer(user uuid.UUID, groups []uuid.UUID) bool {
	return slices.Contains(r.ReviewUsers, user) || slices.ContainsFunc(groups, func(g uuid.UUID) bool { return slices.Contains(r.ReviewGroups, g) })
}

// ExpireReviews records the pending reviews past their end, at most 500,
// and returns how many.
func (s *Service) ExpireReviews(ctx context.Context) (int, error) {
	// Reviews are tenant rows: each organization is read in its own scope
	// (a system transaction sees none of them).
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
			rows, err := tx.Query(ctx, `SELECT id FROM command_reviews WHERE org_id = $1 AND status = 'pending' AND expires_at <= $2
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
			if err := s.expireReview(ctx, org, id); err != nil {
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

// ExpireReviewsEvery records expired reviews every minute, so that one
// whose gateway stopped asking still ends.
func (s *Service) ExpireReviewsEvery(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.ExpireReviews(ctx); err != nil && ctx.Err() == nil {
			log(ctx, "expiring command reviews failed", "error", err.Error())
		}
	}
}
