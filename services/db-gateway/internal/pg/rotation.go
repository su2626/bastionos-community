// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Rotation of PostgreSQL passwords (ADR-0139): the gateway signs in as the
// account, as for a session, and runs ALTER ROLE CURRENT_USER PASSWORD with
// a SCRAM-SHA-256 verifier it computes, so that the password itself never
// reaches the server, its logs or pg_stat_activity.

// Rotation is the PostgreSQL rotation engine of s.
func (s *Server) Rotation() dbcore.RotationEngine { return rotation{s} }

type rotation struct{ s *Server }

// rotationStartup: the postgres database, present in every cluster.
var rotationStartup = map[string]string{"database": "postgres", "application_name": "bastionos-rotation"}

// scramIterations is PostgreSQL's default for SCRAM-SHA-256.
const scramIterations = 4096

// connect signs in with password and reads until the server is ready; it
// returns the server's major version.
func (r rotation) connect(ctx context.Context, g Grant, password string) (net.Conn, *bufio.Reader, int, error) {
	conn, _, err := r.s.openWith(ctx, g, rotationStartup, dbcore.Credentials{Password: password})
	switch {
	case errors.Is(err, errServerAuth):
		return nil, nil, 0, fmt.Errorf("%w: %w", dbcore.ErrRotationSignIn, err)
	case err != nil:
		return nil, nil, 0, fmt.Errorf("%w: %w", dbcore.ErrRotationUnreachable, err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	major := 0
	for {
		m, err := readMessage(br, maxMessage)
		if err != nil {
			_ = conn.Close()
			return nil, nil, 0, fmt.Errorf("%w: %w", dbcore.ErrRotationUnreachable, err)
		}
		switch m.typ {
		case 'S':
			if k, v, ok := parameter(m.body); ok && k == "server_version" {
				if f := strings.FieldsFunc(v, func(c rune) bool { return c < '0' || c > '9' }); len(f) > 0 {
					major, _ = strconv.Atoi(f[0])
				}
			}
		case 'E':
			_ = conn.Close()
			return nil, nil, 0, fmt.Errorf("%w: %s", dbcore.ErrRotationSignIn, errorText(m.body))
		case 'Z':
			return conn, br, major, nil
		}
	}
}

// parameter reads a ParameterStatus body.
func parameter(body []byte) (string, string, bool) {
	k, rest, ok := strings.Cut(string(body), "\x00")
	if !ok {
		return "", "", false
	}
	v, _, ok := strings.Cut(rest, "\x00")
	return k, v, ok && v != ""
}

// Change sets the account's own password to next.
func (r rotation) Change(ctx context.Context, g Grant, current, next string) error {
	conn, br, major, err := r.connect(ctx, g, current)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if major < 10 {
		// No SCRAM before PostgreSQL 10: the verifier would be taken as
		// the password itself.
		return fmt.Errorf("%w: PostgreSQL %d has no SCRAM-SHA-256", dbcore.ErrRotationRefused, major)
	}
	verifier, err := scramVerifier(next)
	if err != nil {
		return fmt.Errorf("%w: %w", dbcore.ErrRotationUnreachable, err)
	}
	q := "ALTER ROLE CURRENT_USER PASSWORD '" + verifier + "'"
	if _, err := conn.Write(message{typ: 'Q', body: cstring(nil, q)}.encode()); err != nil {
		return err
	}
	var refused string
	for {
		m, err := readMessage(br, maxMessage)
		if err != nil {
			return err
		}
		switch m.typ {
		case 'E':
			refused = errorText(m.body)
		case 'Z':
			if refused != "" {
				return fmt.Errorf("%w: %s", dbcore.ErrRotationRefused, refused)
			}
			_, _ = conn.Write(message{typ: 'X'}.encode())
			return nil
		}
	}
}

// SignIn signs in with password.
func (r rotation) SignIn(ctx context.Context, g Grant, password string) error {
	conn, _, _, err := r.connect(ctx, g, password)
	if err != nil {
		return err
	}
	_, _ = conn.Write(message{typ: 'X'}.encode())
	return conn.Close()
}

// scramVerifier is the SCRAM-SHA-256 verifier of password, as PostgreSQL
// stores it (RFC 7677, a random 16-byte salt).
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, scramIterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", scramIterations, enc(salt), enc(stored[:]), enc(mac(salted, "Server Key"))), nil
}
