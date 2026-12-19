// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Rotation of MySQL and MariaDB passwords (ADR-0139): the gateway signs in
// as the account, as for a session, and changes its own password: ALTER
// USER CURRENT_USER() on MySQL, with REPLACE and the current password from
// 8.0.13 (the server may require it); SET PASSWORD on MariaDB. MySQL
// rewrites both in its logs. ClickHouse is not rotated.

// Rotation is the MySQL and MariaDB rotation engine of s.
func (s *Server) Rotation() dbcore.RotationEngine { return rotation{s} }

type rotation struct{ s *Server }

// rotateUnverified lets tests change passwords over links that are not
// verified; never set otherwise.
var rotateUnverified = false

// rotationResponse is the handshake of the gateway's own connection: the
// capabilities every supported server has, utf8mb4.
var rotationResponse = response{caps: capLongPassword | capProtocol41 | capTransactions | capSecureConnection | capPluginAuth |
	capPluginAuthLenenc, maxPacket: maxPayload, charset: 45}

func (r rotation) connect(ctx context.Context, g dbcore.Grant, password string) (signedIn, error) {
	in, err := r.s.openWith(ctx, g, rotationResponse, dbcore.Credentials{Password: password})
	switch {
	case errors.Is(err, errServerAuth):
		return signedIn{}, fmt.Errorf("%w: %w", dbcore.ErrRotationSignIn, err)
	case errors.Is(err, errFullAuth):
		return signedIn{}, fmt.Errorf("%w: %w", dbcore.ErrRotationNeedsVerifiedTLS, err)
	case err != nil:
		return signedIn{}, fmt.Errorf("%w: %w", dbcore.ErrRotationUnreachable, err)
	}
	return in, nil
}

// Change sets the account's own password to next.
func (r rotation) Change(ctx context.Context, g dbcore.Grant, current, next string) error {
	in, err := r.connect(ctx, g, current)
	if err != nil {
		return err
	}
	conn := in.conn
	defer func() { _ = conn.Close() }()
	if !in.verified && !rotateUnverified {
		// The statement carries the new password itself, which goes only
		// over verified TLS (and caching_sha2_password asks for it again
		// once its cache is emptied).
		return fmt.Errorf("%w: %s", dbcore.ErrRotationNeedsVerifiedTLS, in.plugin)
	}
	q, err := changeStatement(in.version, current, next)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := writePacket(conn, 0, append([]byte{comQuery}, q...)); err != nil {
		return err
	}
	p, err := readPacket(conn, 1<<16)
	switch {
	case err != nil:
		return err
	case len(p.payload) > 0 && p.payload[0] == 0xff:
		return fmt.Errorf("%w: %s", dbcore.ErrRotationRefused, errText(p.payload))
	case len(p.payload) == 0 || p.payload[0] != 0x00:
		return errProtocol
	}
	_ = writePacket(conn, 0, []byte{comQuit})
	return nil
}

// SignIn signs in with password.
func (r rotation) SignIn(ctx context.Context, g dbcore.Grant, password string) error {
	in, err := r.connect(ctx, g, password)
	if err != nil {
		return err
	}
	_ = writePacket(in.conn, 0, []byte{comQuit})
	return in.conn.Close()
}

// changeStatement is the statement that changes the signed-in account's
// password on a server of version.
func changeStatement(version, current, next string) (string, error) {
	if strings.ContainsAny(current+next, `'\`) || strings.ContainsFunc(current+next, func(c rune) bool { return c < ' ' }) {
		return "", fmt.Errorf("%w: a password the gateway does not quote", dbcore.ErrRotationRefused)
	}
	switch {
	case isClickHouse(version):
		return "", fmt.Errorf("%w: ClickHouse accounts are not rotated", dbcore.ErrRotationRefused)
	case strings.Contains(version, "MariaDB"):
		return "SET PASSWORD = PASSWORD('" + next + "')", nil
	case versionAtLeast(version, 8, 0, 13):
		return "ALTER USER CURRENT_USER() IDENTIFIED BY '" + next + "' REPLACE '" + current + "'", nil
	}
	return "ALTER USER CURRENT_USER() IDENTIFIED BY '" + next + "'", nil
}

// versionAtLeast compares the leading major.minor.patch of version.
func versionAtLeast(version string, want ...int) bool {
	head, _, _ := strings.Cut(version, "-")
	parts := strings.Split(head, ".")
	for i, w := range want {
		if i >= len(parts) {
			return false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		if n != w {
			return n > w
		}
	}
	return true
}
