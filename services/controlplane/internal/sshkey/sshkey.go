// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sshkey keeps the SSH public keys users sign in to the SSH gateway
// with (EP-SSH-01, ADR-0161).
//
// A user registers the public half of a key in their settings; the private
// half never reaches BastionOS. The key stands for the user's password on
// the SSH gateway only: the second factor, the sign-in rules and the access
// rules apply as after a password. A key ends when its user removes it, when
// the user is disabled and when the user's password is set again.
package sshkey

import (
	"context"
	"crypto/rsa"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Limits.
const (
	MaxPerUser    = 20
	MaxNameLength = 64
	// MaxLength bounds what a user pastes, a comment included.
	MaxLength  = 8192
	minRSABits = 2048
	maxRSABits = 8192
)

// Errors.
var (
	ErrInvalidName = errors.New("invalid SSH key name")
	// ErrPrivateKey: a private key was given. It must not be kept, nor
	// written anywhere.
	ErrPrivateKey = errors.New("a private key was given")
	ErrInvalidKey = errors.New("not an SSH public key")
	// ErrUnsupported: a public key of a kind or a size that is refused.
	ErrUnsupported = errors.New("unsupported SSH public key")
	ErrDuplicate   = errors.New("SSH key already registered")
	ErrTooMany     = errors.New("too many SSH keys")
	ErrNotFound    = errors.New("SSH key not found")
)

// Key is a registered key.
type Key struct {
	ID     uuid.UUID
	UserID uuid.UUID
	Name   string
	// PublicKey is in authorized_keys format, without a comment.
	PublicKey       string
	Fingerprint     string
	CreatedAt       time.Time
	LastUsedAt      *time.Time
	LastUsedAddress string
}

// Service manages the keys.
type Service struct {
	db  *store.DB
	now func() time.Time
}

// New returns a service on db.
func New(db *store.DB) *Service { return &Service{db: db, now: time.Now} }

// Parse reads the public key a user gave: one line in authorized_keys
// format, without options. It returns the key and its comment.
func Parse(text string) (ssh.PublicKey, string, error) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "PRIVATE KEY") || strings.HasPrefix(text, "PuTTY-User-Key-File") {
		return nil, "", ErrPrivateKey
	}
	if text == "" || len(text) > MaxLength || strings.ContainsAny(text, "\r\n") {
		return nil, "", ErrInvalidKey
	}
	key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(options) > 0 {
		return nil, "", ErrInvalidKey
	}
	if !Supported(key) {
		return nil, "", ErrUnsupported
	}
	return key, comment, nil
}

// Supported reports whether key is of a kind and a size a user may sign in
// with: Ed25519, ECDSA (NIST curves), either held by a security key, or RSA
// from 2048 bits. Certificates and DSA are not.
func Supported(key ssh.PublicKey) bool {
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return true
	case ssh.KeyAlgoRSA:
		c, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return false
		}
		k, ok := c.CryptoPublicKey().(*rsa.PublicKey)
		return ok && k.N.BitLen() >= minRSABits && k.N.BitLen() <= maxRSABits
	}
	return false
}

// name returns the name to keep: the one given, or the key's comment.
func name(given, comment string) (string, error) {
	n := strings.TrimSpace(given)
	if n == "" {
		n = strings.TrimSpace(comment)
		if r := []rune(n); len(r) > MaxNameLength {
			n = strings.TrimSpace(string(r[:MaxNameLength]))
		}
	}
	if n == "" || len([]rune(n)) > MaxNameLength || strings.ContainsFunc(n, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", ErrInvalidName
	}
	return n, nil
}

// Add registers a public key for user.
func (s *Service) Add(ctx context.Context, user iam.User, given, text, address string) (Key, error) {
	key, comment, err := Parse(text)
	if err != nil {
		return Key{}, err
	}
	n, err := name(given, comment)
	if err != nil {
		return Key{}, err
	}
	k := Key{
		ID: uuid.New(), UserID: user.ID, Name: n, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: ssh.FingerprintSHA256(key), CreatedAt: s.now().UTC().Truncate(time.Microsecond),
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// One addition at a time per user, so that the count holds.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('user_ssh_keys:' || $1::text, 0))", user.ID); err != nil {
			return err
		}
		var n int
		var known bool
		if err := tx.QueryRow(ctx, "SELECT count(*), coalesce(bool_or(fingerprint = $2), false) FROM user_ssh_keys WHERE user_id = $1",
			user.ID, k.Fingerprint).Scan(&n, &known); err != nil {
			return err
		}
		switch {
		case known:
			return ErrDuplicate
		case n >= MaxPerUser:
			return ErrTooMany
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_ssh_keys (id, user_id, name, public_key, fingerprint, created_at, created_address)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''))`,
			k.ID, k.UserID, k.Name, k.PublicKey, k.Fingerprint, k.CreatedAt, truncate(address, 64)); err != nil {
			return err
		}
		return record(ctx, tx, "create", k)
	})
	if err != nil {
		return Key{}, err
	}
	return k, nil
}

const columns = "id, user_id, name, public_key, fingerprint, created_at, last_used_at, COALESCE(last_used_address, '')"

func scan(row pgx.CollectableRow) (Key, error) {
	var k Key
	err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.PublicKey, &k.Fingerprint, &k.CreatedAt, &k.LastUsedAt, &k.LastUsedAddress)
	return k, err
}

// List returns the keys of user, newest first.
func (s *Service) List(ctx context.Context, user uuid.UUID) ([]Key, error) {
	out := []Key{}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+columns+" FROM user_ssh_keys WHERE user_id = $1 ORDER BY created_at DESC, id", user)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scan)
		return err
	})
	return out, err
}

// Delete removes key id of user: it signs in no more.
func (s *Service) Delete(ctx context.Context, user, id uuid.UUID) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "DELETE FROM user_ssh_keys WHERE id = $1 AND user_id = $2 RETURNING "+columns, id, user)
		if err != nil {
			return err
		}
		k, err := pgx.CollectExactlyOneRow(rows, scan)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return record(ctx, tx, "delete", k)
	})
}

// Find returns the key of user that is key, or ErrNotFound.
func (s *Service) Find(ctx context.Context, user uuid.UUID, key ssh.PublicKey) (Key, error) {
	if !Supported(key) {
		return Key{}, ErrNotFound
	}
	var k Key
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+columns+" FROM user_ssh_keys WHERE user_id = $1 AND fingerprint = $2",
			user, ssh.FingerprintSHA256(key))
		if err != nil {
			return err
		}
		k, err = pgx.CollectExactlyOneRow(rows, scan)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Key{}, ErrNotFound
	} else if err != nil {
		return Key{}, err
	}
	if k.PublicKey != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) {
		return Key{}, ErrNotFound
	}
	return k, nil
}

// Used records a sign-in with key id from address.
func (s *Service) Used(ctx context.Context, id uuid.UUID, address string) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE user_ssh_keys SET last_used_at = $2, last_used_address = NULLIF($3, '') WHERE id = $1",
			id, s.now(), truncate(address, 64))
		return err
	})
}

func record(ctx context.Context, tx pgx.Tx, action string, k Key) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
		Target: map[string]string{"ssh_key_id": k.ID.String(), "user_id": k.UserID.String()},
		Data:   audit.Change("ssh_key", action, k.ID, map[string]any{"name": k.Name, "fingerprint": k.Fingerprint}),
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// SSOWindow is how long after their last single sign-on a user of an
// identity provider may still sign in with an SSH key (ADR-0161). A
// provider that cannot be asked about them without a browser says no more:
// someone removed there loses their keys' access within this time.
const SSOWindow = 7 * 24 * time.Hour

// SSOLogin tells about a user who signs in through an identity provider:
// whether the provider is active and when they last did. linked is false
// for any other user.
func (s *Service) SSOLogin(ctx context.Context, user uuid.UUID) (linked, active bool, last time.Time, err error) {
	var at *time.Time
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT active, last_login_at FROM bastionos_user_sso_login($1)", user).Scan(&active, &at)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, time.Time{}, nil
	}
	if at != nil {
		last = *at
	}
	return err == nil, active, last, err
}
