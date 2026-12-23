// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

/*
 * Login of directory users (ADR-0030). A user a directory owns proves their
 * password to that directory: the control plane binds with the directory's
 * bind account, finds the user by the immutable identifier it linked them
 * with, checks that the entry is still in scope and enabled, then binds as
 * that entry with the password given. No hash of a directory password is
 * kept, and a user disabled or removed in the directory cannot log in even
 * before the next run.
 */

// loginTimeout bounds a login against a directory: connect, find, bind.
const loginTimeout = 15 * time.Second

// Refusal is a login the directory refused; Reason is a stable code for
// the audit trail, never shown to the client.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "directory login refused: " + r.Reason }

// RefusalReason is the reason, for callers that do not import this package.
func (r *Refusal) RefusalReason() string { return r.Reason }

// Reasons of a refusal.
const (
	RefusedEmptyPassword = "empty_password"
	RefusedDisabled      = "directory_disabled"
	RefusedNotFound      = "not_in_directory"
	RefusedAmbiguous     = "ambiguous_entry"
	RefusedAccount       = "disabled_in_directory"
	RefusedPassword      = "wrong_password"
	RefusedUnavailable   = "directory_unavailable"
)

// errNotFound and errWrongPassword are a Checker's answers.
var (
	errNotFound      = errors.New("no such entry")
	errAmbiguous     = errors.New("more than one entry")
	errWrongPassword = errors.New("wrong password")
)

// Checker finds a user in a directory and checks their password, over a
// connection bound with the directory's bind account.
type Checker interface {
	// Lookup returns the user whose immutable identifier is externalID, in
	// the directory's user scope, with the DN to bind as.
	Lookup(ctx context.Context, externalID string) (Entry, string, error)
	// CheckPassword binds as dn with password.
	CheckPassword(ctx context.Context, dn, password string) error
	Close() error
}

func dialChecker(ctx context.Context, d Directory, password string) (Checker, error) {
	src, err := DialLDAP(ctx, d, password)
	if err != nil {
		return nil, err
	}
	c, ok := src.(*ldapSource)
	if !ok {
		_ = src.Close()
		return nil, errors.New("unexpected source")
	}
	return c, nil
}

// Verify checks the password of user against the directory that owns them.
// It reports false when no directory owns the user (the caller checks a
// local password then). Otherwise a nil error accepts the password, and a
// *Refusal refuses it; any other error is the control plane's own failure.
func (s *Store) Verify(ctx context.Context, user uuid.UUID, password string) (bool, error) {
	return s.verify(ctx, user, func(ctx context.Context, c Checker, dn string) error {
		return c.CheckPassword(ctx, dn, password)
	}, password == "")
}

// Present is Verify for a user who signs in without their password, with
// an SSH key (ADR-0161): the directory must still hold them, enabled and in
// its user scope.
func (s *Store) Present(ctx context.Context, user uuid.UUID) (bool, error) {
	return s.verify(ctx, user, nil, false)
}

// verify finds user in the directory that owns them, then applies check,
// when not nil, to their entry. empty refuses the user before the directory
// is asked.
func (s *Store) verify(ctx context.Context, user uuid.UUID, check func(ctx context.Context, c Checker, dn string) error, empty bool) (bool, error) {
	var org, dirID uuid.UUID
	var external string
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT org_id, directory_id, external_id FROM bastionos_user_directory($1)", user).
			Scan(&org, &dirID, &external)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return true, err
	}
	if empty {
		// An empty password would be an unauthenticated bind.
		return true, &Refusal{RefusedEmptyPassword}
	}
	d, err := s.Get(ctx, org, dirID)
	if err != nil {
		return true, err
	}
	if d.Status != iam.StatusActive {
		return true, &Refusal{RefusedDisabled}
	}
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	bind, err := s.bindPassword(ctx, d)
	if err != nil {
		s.log(ctx, "directory login: no bind password", "directory", d.ID.String(), "error", err)
		return true, &Refusal{RefusedUnavailable}
	}
	c, err := s.DialChecker(ctx, d, bind)
	if err != nil {
		s.log(ctx, "directory login: directory unavailable", "directory", d.ID.String(), "error", err)
		return true, &Refusal{RefusedUnavailable}
	}
	defer func() { _ = c.Close() }()
	e, dn, err := c.Lookup(ctx, external)
	switch {
	case errors.Is(err, errNotFound):
		return true, &Refusal{RefusedNotFound}
	case errors.Is(err, errAmbiguous):
		return true, &Refusal{RefusedAmbiguous}
	case err != nil:
		s.log(ctx, "directory login: lookup failed", "directory", d.ID.String(), "error", err)
		return true, &Refusal{RefusedUnavailable}
	case e.Disabled:
		return true, &Refusal{RefusedAccount}
	}
	if check == nil {
		return true, nil
	}
	err = check(ctx, c, dn)
	switch {
	case errors.Is(err, errWrongPassword):
		return true, &Refusal{RefusedPassword}
	case err != nil:
		s.log(ctx, "directory login: bind failed", "directory", d.ID.String(), "error", err)
		return true, &Refusal{RefusedUnavailable}
	}
	return true, nil
}

// idFilter matches an entry by the identifier externalID gave it: an
// objectGUID back to its bytes, a hexadecimal value as bytes or as text,
// any other value as text.
func idFilter(attr, id string) string {
	if strings.EqualFold(attr, "objectGUID") {
		if b, ok := parseGUID(id); ok {
			return "(" + attr + "=" + escapeBytes(b) + ")"
		}
	}
	text := "(" + attr + "=" + ldap.EscapeFilter(id) + ")"
	if b, err := hex.DecodeString(id); err == nil && len(b) > 0 {
		return "(|" + text + "(" + attr + "=" + escapeBytes(b) + "))"
	}
	return text
}

// parseGUID reverses formatGUID.
func parseGUID(s string) ([]byte, bool) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(b[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(b[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(b[8:], raw[8:])
	return b, true
}

func escapeBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		sb.WriteString(`\`)
		sb.WriteString(hex.EncodeToString([]byte{c}))
	}
	return sb.String()
}

// Lookup finds the user in the directory's user scope, under its filter.
func (s *ldapSource) Lookup(ctx context.Context, externalID string) (Entry, string, error) {
	defer s.watch(ctx)()
	d := s.d
	attrs := []string{d.IDAttribute, d.UsernameAttribute}
	if d.Flavor == FlavorActiveDirectory {
		attrs = append(attrs, "userAccountControl")
	} else {
		attrs = append(attrs, "nsAccountLock")
	}
	filter := "(&" + d.UserFilter + idFilter(d.IDAttribute, externalID) + ")"
	req := ldap.NewSearchRequest(d.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(loginTimeout.Seconds()), false, filter, attrs, nil)
	res, err := s.conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return Entry{}, "", errAmbiguous
		}
		if ctx.Err() != nil {
			return Entry{}, "", ctx.Err()
		}
		return Entry{}, "", describe("search", err)
	}
	switch {
	case len(res.Entries) == 0:
		return Entry{}, "", errNotFound
	case len(res.Entries) > 1:
		return Entry{}, "", errAmbiguous
	}
	e := res.Entries[0]
	u := userEntry(d, e)
	if u.ExternalID != externalID {
		// A text match the identifier does not confirm (case, encoding).
		return Entry{}, "", errNotFound
	}
	return u, e.DN, nil
}

// CheckPassword binds as dn. The connection then acts as that user, so it
// is used for nothing else.
func (s *ldapSource) CheckPassword(ctx context.Context, dn, password string) error {
	if password == "" {
		return errWrongPassword
	}
	defer s.watch(ctx)()
	err := s.conn.Bind(dn, password)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return errWrongPassword
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return describe("bind", err)
	}
	return nil
}
