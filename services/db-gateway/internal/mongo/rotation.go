// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Rotation of MongoDB passwords (ADR-0139): the gateway signs in as the
// account, as for a session, and runs updateUser on the account itself in
// its authentication database, which needs the changeOwnPassword action.
// The command carries the new password: only over verified TLS.

// Rotation is the MongoDB rotation engine of s.
func (s *Server) Rotation() dbcore.RotationEngine { return rotation{s} }

type rotation struct{ s *Server }

// rotateUnverified lets tests change passwords over links that are not
// verified; never set otherwise.
var rotateUnverified = false

// conn is a connection signed in to a server and its reader.
type conn struct {
	net.Conn
	sr *bufio.Reader
}

func (r rotation) connect(ctx context.Context, g dbcore.Grant, password string) (*conn, error) {
	c, sr, _, err := r.s.openWith(ctx, g, nil, dbcore.Credentials{Password: password})
	switch {
	case errors.Is(err, errServerAuth):
		return nil, fmt.Errorf("%w: %w", dbcore.ErrRotationSignIn, err)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", dbcore.ErrRotationUnreachable, err)
	}
	return &conn{Conn: c, sr: sr}, nil
}

// Change sets the account's own password to next.
func (r rotation) Change(ctx context.Context, g dbcore.Grant, current, next string) error {
	if r.s.Upstream.Mode != UpstreamVerifyFull && !rotateUnverified {
		// updateUser carries the new password itself, which goes only
		// over verified TLS.
		return fmt.Errorf("%w: %s", dbcore.ErrRotationNeedsVerifiedTLS, r.s.Upstream.Mode)
	}
	c, err := r.connect(ctx, g, current)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	reply, err := r.s.command(c.Conn, c.sr, bson.D{{Key: "updateUser", Value: g.Username}, {Key: "pwd", Value: next},
		{Key: "$db", Value: authSource}})
	if err != nil && reply != nil {
		msg, _ := reply.Lookup("errmsg").StringValueOK()
		return fmt.Errorf("%w: %s", dbcore.ErrRotationRefused, msg)
	}
	return err
}

// SignIn signs in with password.
func (r rotation) SignIn(ctx context.Context, g dbcore.Grant, password string) error {
	c, err := r.connect(ctx, g, password)
	if err != nil {
		return err
	}
	return c.Close()
}
