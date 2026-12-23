// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// Connection confirmations (ADR-0138). An access policy may ask a reviewer
// to confirm each connection: the control plane answers the request for
// one with the confirmation it waits for, and the gateway keeps the
// client waiting, asking the control plane, until it is approved (then it
// asks for the connection again), denied or expired.

const codeConfirmationRequired = "CONFIRMATION_REQUIRED"

const (
	msgConfirmWait    = "A reviewer must confirm this connection. Waiting..."
	msgConfirmExpired = "Nobody confirmed this connection in time."
)

// ConfirmationState is what the control plane says of a confirmation.
type ConfirmationState struct {
	Status    string    `json:"status"`
	Reviewer  string    `json:"reviewer,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ConfirmationWaiter is a control plane that holds connections for a
// confirmation.
type ConfirmationWaiter interface {
	// ConfirmationWait answers the state of confirmation review of org,
	// asked by session, once it is decided or after at most wait.
	ConfirmationWait(ctx context.Context, session, org, review string, wait time.Duration) (ConfirmationState, error)
}

// ConfirmationWait implements ConfirmationWaiter.
func (c *HTTPControlPlane) ConfirmationWait(ctx context.Context, session, org, review string, wait time.Duration) (ConfirmationState, error) {
	var st ConfirmationState
	err := c.call(ctx, "/connection-confirmation/wait", map[string]any{"session": session, "org_id": org, "review_id": review,
		"wait_seconds": int(wait / time.Second)}, &st)
	return st, err
}

var errNotConfirmed = errors.New("connection not confirmed")

// awaitConfirmation holds the connection until its confirmation is
// approved. Anything else refuses it, and the user is told why; the end of
// parent stops the wait.
func (c *conn) awaitConfirmation(parent context.Context, challenge ssh.KeyboardInteractiveChallenge, org, review string) error {
	w, ok := c.s.CP.(ConfirmationWaiter)
	if !ok || org == "" || review == "" {
		say(challenge, msgUnavailable)
		return errors.New("control plane cannot hold a connection")
	}
	say(challenge, msgConfirmWait)
	if c.extend != nil {
		c.extend(signInWaitMax + time.Minute)
	}
	ctx, cancel := context.WithTimeout(parent, signInWaitMax)
	defer cancel()
	failures := 0
	for {
		st, err := w.ConfirmationWait(ctx, c.session, org, review, signInWait)
		if err != nil {
			failures++
			if parent.Err() != nil {
				return parent.Err()
			}
			if ctx.Err() != nil || failures >= signInFailures || Code(err) == "UNAUTHENTICATED" || Code(err) == "TARGET_NOT_FOUND" {
				say(challenge, msgUnavailable)
				return fmt.Errorf("waiting for the confirmation: %w", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		failures = 0
		switch st.Status {
		case reviewPending:
			if parent.Err() != nil {
				return parent.Err()
			}
			continue
		case reviewApproved:
			say(challenge, fmt.Sprintf("Connection confirmed by %s.", st.Reviewer))
			if c.extend != nil {
				c.extend(signInTimeout)
			}
			return nil
		case reviewDenied:
			msg := fmt.Sprintf("Connection refused by %s.", st.Reviewer)
			if st.Comment != "" {
				msg = fmt.Sprintf("Connection refused by %s: %s", st.Reviewer, st.Comment)
			}
			say(challenge, msg)
			return errNotConfirmed
		default:
			say(challenge, msgConfirmExpired)
			return errNotConfirmed
		}
	}
}
