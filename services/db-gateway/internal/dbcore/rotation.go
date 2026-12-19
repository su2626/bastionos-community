// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"context"
	"errors"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// Rotation of database passwords (ADR-0139). The control plane queues the
// rotations a module asks for; a database gateway claims those of the
// protocols it rotates, signs in to the server with the current password,
// changes the account's own password with a statement of the server's
// dialect, and signs in with the new one.

// RotationGrant is the rotation of a grant of mode rotate: the new
// password, wrapped, at the account's own secret path.
type RotationGrant struct {
	ID          string                `json:"id"`
	NewPassword openbao.WrappedSecret `json:"new_password"`
	Method      string                `json:"method,omitempty"`
	Protocol    string                `json:"protocol,omitempty"`
}

// ModeRotate is the mode of a rotation's grant.
const ModeRotate = "rotate"

var errNoContent = errors.New("no content")

// ClaimRotation asks for the oldest rotation of protocols waiting for a
// database gateway, waiting at most wait; found is false when none came.
func (c *HTTPControlPlane) ClaimRotation(ctx context.Context, wait time.Duration, protocols []string) (g Grant, found bool, err error) {
	err = c.call(ctx, "/rotations/claim", map[string]any{"wait_seconds": int(wait / time.Second), "enforces_actions": true,
		"database_protocols": protocols}, &g)
	switch {
	case errors.Is(err, errNoContent):
		return Grant{}, false, nil
	case err != nil:
		return Grant{}, false, err
	}
	return g, true, nil
}

// Rotation reports what became of the rotation of g's connection:
// succeeded, failed or uncertain, with a reason code.
func (c *HTTPControlPlane) Rotation(ctx context.Context, g Grant, outcome, reason string) error {
	return c.call(ctx, "/connections/"+g.ID+"/rotation", map[string]string{"org_id": g.OrgID, "outcome": outcome, "reason": reason}, nil)
}

// RotationEngine changes passwords on the servers of one protocol, signing
// in as a session does (the same upstream TLS, the same checks).
type RotationEngine interface {
	// Change signs in to g's server as its account with current and
	// changes the account's own password to next. Its errors wrap
	// ErrRotationUnreachable or ErrRotationSignIn when nothing was sent,
	// ErrRotationRefused when the server refused the change; any other
	// error leaves the outcome unknown.
	Change(ctx context.Context, g Grant, current, next string) error
	// SignIn signs in to g's server as its account with password, then
	// leaves: nil when it signs in, an error wrapping ErrRotationSignIn
	// when the server refuses it.
	SignIn(ctx context.Context, g Grant, password string) error
}

// Errors of a RotationEngine.
var (
	// ErrRotationUnreachable: the server could not be reached or its link
	// protected; nothing was sent.
	ErrRotationUnreachable = errors.New("the database server could not be reached")
	// ErrRotationSignIn: the server refused the password.
	ErrRotationSignIn = errors.New("the database server refused the password")
	// ErrRotationRefused: the server refused the change (rights, policy,
	// version); the account keeps its password.
	ErrRotationRefused = errors.New("the database server refused the change")
	// ErrRotationNeedsVerifiedTLS: the account could not sign in after the
	// change without sending its password over TLS that is not verified
	// (MySQL's caching_sha2_password); nothing was changed.
	ErrRotationNeedsVerifiedTLS = errors.New("the change needs verified TLS to the database server")
)
