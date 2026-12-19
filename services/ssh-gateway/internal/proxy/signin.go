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

// Sign-in reviews (ADR-0137). A sign-in rule of the control plane may
// hold a sign-in until a reviewer confirms it: the session comes back in
// the state approval, and the gateway keeps the client waiting, asking
// the control plane, until the review is approved, denied or expired.

// SignInState is what the control plane says of a held sign-in.
type SignInState struct {
	MFAState  string    `json:"mfa_state"`
	Status    string    `json:"status"`
	Reviewer  string    `json:"reviewer,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SignInWaiter is a control plane that holds sign-ins for a review.
type SignInWaiter interface {
	// SignInWait answers the state of the review that holds session once
	// it is decided, or after at most wait.
	SignInWait(ctx context.Context, session string, wait time.Duration) (SignInState, error)
}

// SignInWait implements SignInWaiter.
func (c *HTTPControlPlane) SignInWait(ctx context.Context, session string, wait time.Duration) (SignInState, error) {
	var st SignInState
	err := c.call(ctx, "/sign-in/wait", map[string]any{"session": session, "wait_seconds": int(wait / time.Second)}, &st)
	return st, err
}

// Waits for a sign-in review: each call lasts signInWait, well within the
// 15 s timeout of the gateway's calls to the control plane; the whole wait
// at most signInWaitMax (the longest review, 30 minutes, and some more);
// five failures in a row end it.
const (
	signInWait     = 10 * time.Second
	signInWaitMax  = 31 * time.Minute
	signInFailures = 5
)

var errSignInRefused = errors.New("sign-in not confirmed")

// awaitApproval holds the sign-in of the connection until its review is
// approved. Anything else refuses it, and the user is told why.
func (c *conn) awaitApproval(challenge ssh.KeyboardInteractiveChallenge) error {
	w, ok := c.s.CP.(SignInWaiter)
	if !ok {
		say(challenge, msgUnavailable)
		return errors.New("control plane cannot hold a sign-in")
	}
	say(challenge, msgApprovalWait)
	if c.extend != nil {
		c.extend(signInWaitMax + time.Minute)
	}
	ctx, cancel := context.WithTimeout(context.Background(), signInWaitMax)
	defer cancel()
	failures := 0
	for {
		st, err := w.SignInWait(ctx, c.session, signInWait)
		if err != nil {
			failures++
			if ctx.Err() != nil || failures >= signInFailures || Code(err) == "UNAUTHENTICATED" {
				say(challenge, msgUnavailable)
				return fmt.Errorf("waiting for the sign-in review: %w", err)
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
			continue
		case reviewApproved:
			if st.MFAState != "complete" {
				say(challenge, msgUnavailable)
				return errSignInRefused
			}
			say(challenge, fmt.Sprintf("Sign-in confirmed by %s.", st.Reviewer))
			if c.extend != nil {
				c.extend(signInTimeout)
			}
			return nil
		case reviewDenied:
			msg := fmt.Sprintf("Sign-in refused by %s.", st.Reviewer)
			if st.Comment != "" {
				msg = fmt.Sprintf("Sign-in refused by %s: %s", st.Reviewer, st.Comment)
			}
			say(challenge, msg)
			return errSignInRefused
		default:
			say(challenge, msgApprovalExpired)
			return errSignInRefused
		}
	}
}
