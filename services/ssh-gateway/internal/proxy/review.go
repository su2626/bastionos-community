// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Command reviews (ADR-0076). A command a review policy matches is held:
// the gateway asks the control plane for a review and waits, without
// passing the command (or the Enter of its line) on, until one of the
// policy's reviewers decides or the review's time runs out. Only an
// approval lets it run; a denial, the end of its time, or a review that
// cannot be asked for or followed refuses it (fail closed).

// Review statuses, as the control plane answers them.
const (
	reviewPending  = "pending"
	reviewApproved = "approved"
	reviewDenied   = "denied"
	reviewExpired  = "expired"
)

// ReviewState is what the control plane says of a review.
type ReviewState struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
	Reviewer  string    `json:"reviewer,omitempty"`
	Comment   string    `json:"comment,omitempty"`
}

// CommandReviewer is a control plane that holds commands for a review.
type CommandReviewer interface {
	// RequestReview asks for it, which a review policy matched, to be
	// held for a review.
	RequestReview(ctx context.Context, g Grant, it CommandItem) (ReviewState, error)
	// WaitReview answers the review's state once it is decided, or after
	// at most wait.
	WaitReview(ctx context.Context, g Grant, id string, wait time.Duration) (ReviewState, error)
}

// RequestReview implements CommandReviewer.
func (c *HTTPControlPlane) RequestReview(ctx context.Context, g Grant, it CommandItem) (ReviewState, error) {
	var st ReviewState
	body := struct {
		OrgID    string     `json:"org_id"`
		Channel  int        `json:"channel"`
		Source   string     `json:"source"`
		Command  string     `json:"command"`
		Redacted bool       `json:"redacted,omitempty"`
		Policy   *PolicyRef `json:"policy"`
		TypedBy  []string   `json:"typed_by,omitempty"`
	}{g.OrgID, it.Channel, it.Source, it.Command, it.Redacted, it.Policy, it.TypedBy}
	err := c.call(ctx, "/connections/"+g.ID+"/command-reviews", body, &st)
	return st, err
}

// WaitReview implements CommandReviewer.
func (c *HTTPControlPlane) WaitReview(ctx context.Context, g Grant, id string, wait time.Duration) (ReviewState, error) {
	var st ReviewState
	body := map[string]any{"org_id": g.OrgID, "wait_seconds": int(wait / time.Second)}
	err := c.call(ctx, "/connections/"+g.ID+"/command-reviews/"+id+"/wait", body, &st)
	return st, err
}

// reviewWait is how long one wait for a review lasts; reviewSlack how
// long after its end the gateway still asks.
const (
	reviewWait  = 10 * time.Second
	reviewSlack = 30 * time.Second
)

// errReviewUnavailable: the command could not be held for a review.
var errReviewUnavailable = errors.New("command review unavailable")

// reviewHolder holds commands of connection g for a review and waits
// for its end. It returns the review's last known state: an error, or a
// state other than approved, refuses the command.
func reviewHolder(rv CommandReviewer, g Grant, log *slog.Logger) func(CommandItem) (ReviewState, error) {
	return func(it CommandItem) (ReviewState, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		st, err := rv.RequestReview(ctx, g, it)
		cancel()
		if err != nil {
			return ReviewState{}, fmt.Errorf("%w: %w", errReviewUnavailable, err)
		}
		end := st.ExpiresAt.Add(reviewSlack)
		failures := 0
		for st.Status == reviewPending {
			if time.Now().After(end) {
				return st, nil // never approved: refused
			}
			ctx, cancel := context.WithTimeout(context.Background(), reviewWait+5*time.Second)
			next, err := rv.WaitReview(ctx, g, st.ID, reviewWait)
			cancel()
			if err != nil {
				// The control plane may be restarting: ask again, a few
				// times, before refusing.
				if failures++; failures >= 5 {
					return st, fmt.Errorf("%w: %w", errReviewUnavailable, err)
				}
				log.Warn("command review unanswered, asking again", "review_id", st.ID, "error", err.Error())
				time.Sleep(time.Duration(failures) * time.Second)
				continue
			}
			failures = 0
			st = next
		}
		return st, nil
	}
}

// holdFor lets l hold commands of connection g for a review, when cp
// can.
func (l *commandLog) holdFor(cp ControlPlane, g Grant, log *slog.Logger) {
	l.warn = log.Warn
	if rv, ok := cp.(CommandReviewer); ok {
		l.hold = reviewHolder(rv, g, log)
	}
}

// reviewRefusal says why a held command did not run.
func reviewRefusal(policy string, st ReviewState, err error) string {
	switch {
	case err != nil || st.ID == "":
		return fmt.Sprintf("command refused by the BastionOS policy %q: it could not be held for a review", policy)
	case st.Status == reviewDenied && st.Comment != "":
		return fmt.Sprintf("command refused by the BastionOS policy %q: denied by %s: %s", policy, st.Reviewer, st.Comment)
	case st.Status == reviewDenied:
		return fmt.Sprintf("command refused by the BastionOS policy %q: denied by %s", policy, st.Reviewer)
	default:
		return fmt.Sprintf("command refused by the BastionOS policy %q: no reviewer approved it in time", policy)
	}
}
