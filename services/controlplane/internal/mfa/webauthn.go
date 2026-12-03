// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

// Security keys and passkeys (WebAuthn) as a second factor of the web
// console (EP-IAM-10, ADR-0056). They add to the TOTP, which stays the
// factor of record: a key is registered only by a user whose TOTP is
// confirmed, with a current code, and removing the TOTP removes the keys.
// SSH sign-ins keep asking for the TOTP code, since a terminal cannot run a
// WebAuthn ceremony.
//
// A ceremony's challenge is kept in the database against the browser
// session that began it, for five minutes, and is used once: a response
// is checked against it and it is deleted, whether the response was good
// or not.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// WebAuthn limits.
const (
	MaxKeys         = 10
	MaxKeyName      = 64
	ChallengeTTL    = 5 * time.Minute
	maxResponseSize = 16 << 10
)

// WebAuthn errors.
var (
	// ErrWebAuthnOff: no public URL is configured, so there is no relying
	// party to register keys for.
	ErrWebAuthnOff = errors.New("webauthn: not configured")
	ErrTooManyKeys = errors.New("webauthn: too many keys")
	ErrNoKeys      = errors.New("webauthn: no key registered")
	ErrKeyExists   = errors.New("webauthn: key already registered")
	ErrBadKeyName  = errors.New("webauthn: invalid key name")
	// ErrNoCeremony: no challenge of this kind is pending for the session
	// (never begun, expired or already used).
	ErrNoCeremony = errors.New("webauthn: no ceremony in progress")
	// ErrKeyRefused: the authenticator's registration response does not
	// verify.
	ErrKeyRefused = errors.New("webauthn: registration refused")
)

// SetWebAuthn enables security keys for the console served at publicURL
// (BASTION_PUBLIC_URL): its host is the relying party ID and its origin the
// only one accepted.
func (s *Store) SetWebAuthn(publicURL string) error {
	u, err := url.Parse(publicURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("webauthn: invalid public URL %q", publicURL)
	}
	if net.ParseIP(u.Hostname()) != nil {
		// Browsers accept only a domain as relying party ID.
		return fmt.Errorf("webauthn: the public URL %q has an IP address, not a host name (use localhost on this machine)", publicURL)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: Issuer,
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
	})
	if err != nil {
		return fmt.Errorf("webauthn: %w", err)
	}
	s.wa = wa
	return nil
}

// WebAuthnAvailable reports whether security keys are enabled.
func (s *Store) WebAuthnAvailable() bool { return s.wa != nil }

// Key is a registered security key, as shown to its owner.
type Key struct {
	ID         uuid.UUID
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// waUser is a user as the WebAuthn library sees it. The user handle is the
// user's UUID: no personal data reaches the authenticator's handle.
type waUser struct {
	user  iam.User
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte { return u.user.ID[:] }
func (u waUser) WebAuthnName() string {
	return u.user.Username
}
func (u waUser) WebAuthnDisplayName() string {
	if u.user.DisplayName != "" {
		return u.user.DisplayName
	}
	return u.user.Username
}
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// storedKey is a credential row.
type storedKey struct {
	id   uuid.UUID
	raw  []byte
	cred webauthn.Credential
}

func loadKeys(ctx context.Context, tx pgx.Tx, user uuid.UUID) ([]storedKey, error) {
	rows, err := tx.Query(ctx, "SELECT id, credential FROM user_webauthn_credentials WHERE user_id = $1 ORDER BY created_at, id", user)
	if err != nil {
		return nil, err
	}
	keys, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (storedKey, error) {
		var k storedKey
		if err := r.Scan(&k.id, &k.raw); err != nil {
			return k, err
		}
		return k, json.Unmarshal(k.raw, &k.cred)
	})
	return keys, err
}

func credentials(keys []storedKey) []webauthn.Credential {
	out := make([]webauthn.Credential, len(keys))
	for i, k := range keys {
		out[i] = k.cred
	}
	return out
}

// Keys lists user's security keys, oldest first.
func (s *Store) Keys(ctx context.Context, user uuid.UUID) ([]Key, error) {
	var keys []Key
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, name, created_at, last_used_at FROM user_webauthn_credentials
			WHERE user_id = $1 ORDER BY created_at, id`, user)
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Key, error) {
			var k Key
			return k, r.Scan(&k.ID, &k.Name, &k.CreatedAt, &k.LastUsedAt)
		})
		return err
	})
	return keys, err
}

func putChallenge(ctx context.Context, tx pgx.Tx, session uuid.UUID, kind string, data *webauthn.SessionData, expires time.Time) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO webauthn_challenges (session_id, kind, data, expires_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (session_id) DO UPDATE SET kind = EXCLUDED.kind, data = EXCLUDED.data, expires_at = EXCLUDED.expires_at`,
		session, kind, b, expires)
	return err
}

// challenge returns the session's pending challenge of this kind, as
// stored.
func (s *Store) challenge(ctx context.Context, session uuid.UUID, kind string) ([]byte, webauthn.SessionData, error) {
	var raw []byte
	var data webauthn.SessionData
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT data FROM webauthn_challenges WHERE session_id = $1 AND kind = $2 AND expires_at > $3",
			session, kind, s.now()).Scan(&raw)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, data, ErrNoCeremony
	}
	if err != nil {
		return nil, data, err
	}
	return raw, data, json.Unmarshal(raw, &data)
}

// useChallenge deletes the challenge that was read as raw; another use of
// it meanwhile makes it fail.
func useChallenge(ctx context.Context, tx pgx.Tx, session uuid.UUID, raw []byte) error {
	tag, err := tx.Exec(ctx, "DELETE FROM webauthn_challenges WHERE session_id = $1 AND data = $2", session, raw)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNoCeremony
	}
	return nil
}

func (s *Store) dropChallenge(ctx context.Context, session uuid.UUID, raw []byte) error {
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM webauthn_challenges WHERE session_id = $1 AND data = $2", session, raw)
		return err
	})
}

// BeginRegistration starts registering a key for user from the browser
// session session, after checking a current code (TOTP, or RADIUS while
// active: ADR-0102). It returns the
// options for navigator.credentials.create, as JSON.
func (s *Store) BeginRegistration(ctx context.Context, user iam.User, session uuid.UUID, code string) ([]byte, error) {
	if s.wa == nil {
		return nil, ErrWebAuthnOff
	}
	p, err := s.PrepareCode(ctx, user, code, false)
	if err != nil {
		return nil, err
	}
	var options []byte
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		keys, err := loadKeys(ctx, tx, user.ID)
		if err != nil {
			return err
		}
		if len(keys) >= MaxKeys {
			return ErrTooManyKeys
		}
		u := waUser{user: user, creds: credentials(keys)}
		creation, data, err := s.wa.BeginRegistration(u,
			webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()),
			webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementDiscouraged),
			webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
		if err != nil {
			return err
		}
		if options, err = json.Marshal(creation); err != nil {
			return err
		}
		if err := p.Commit(ctx, tx); err != nil {
			return err
		}
		return putChallenge(ctx, tx, session, "register", data, s.now().Add(ChallengeTTL))
	})
	if err != nil {
		return nil, err
	}
	return options, nil
}

// FinishRegistration checks the authenticator's response to the
// registration begun by session and stores the key under name.
func (s *Store) FinishRegistration(ctx context.Context, user iam.User, session uuid.UUID, name string, response []byte) (Key, error) {
	if s.wa == nil {
		return Key{}, ErrWebAuthnOff
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > MaxKeyName || !utf8.ValidString(name) {
		return Key{}, ErrBadKeyName
	}
	raw, data, err := s.challenge(ctx, session, "register")
	if err != nil {
		return Key{}, err
	}
	cred, err := s.verifyRegistration(ctx, user, data, response)
	if err != nil {
		if derr := s.dropChallenge(ctx, session, raw); derr != nil {
			return Key{}, derr
		}
		return Key{}, err
	}
	b, err := json.Marshal(cred)
	if err != nil {
		return Key{}, err
	}
	// While RADIUS is the second factor, a user without an authenticator
	// app may hold keys too: RADIUS stands where the app stands (ADR-0102).
	remote, err := s.RemoteActive(ctx)
	if err != nil {
		return Key{}, err
	}
	k := Key{ID: uuid.New(), Name: name, CreatedAt: s.now()}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if err := useChallenge(ctx, tx, session, raw); err != nil {
			return err
		}
		// The key count is checked again under the user's row lock: two
		// registrations at once do not pass the limit together.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", user.ID); err != nil {
			return err
		}
		var n int
		var totp bool
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_webauthn_credentials WHERE user_id = $1),
				EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL)`, user.ID).Scan(&n, &totp); err != nil {
			return err
		}
		if !totp && !remote {
			// The TOTP was removed meanwhile, and the keys with it.
			return ErrNotEnrolled
		}
		if n >= MaxKeys {
			return ErrTooManyKeys
		}
		_, err := tx.Exec(ctx, `INSERT INTO user_webauthn_credentials (id, user_id, name, credential_id, credential, created_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, k.ID, user.ID, k.Name, cred.ID, b, k.CreatedAt)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrKeyExists
		}
		if err != nil {
			return err
		}
		// The session has shown a key: it no longer counts as one
		// completed with a code of the app or of RADIUS (ADR-0062,
		// ADR-0102). Only this session: another one of the user, opened
		// with a code, has shown nothing.
		if _, err := tx.Exec(ctx, "UPDATE sessions SET second_factor = 'webauthn' WHERE id = $1 AND second_factor IN ('totp', 'radius')", session); err != nil {
			return err
		}
		return keyChanged(ctx, tx, user.ID, "add_key", k.ID, k.Name)
	})
	if err != nil {
		return Key{}, err
	}
	return k, nil
}

func (s *Store) verifyRegistration(ctx context.Context, user iam.User, data webauthn.SessionData, response []byte) (*webauthn.Credential, error) {
	if len(response) > maxResponseSize {
		return nil, ErrKeyRefused
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyRefused, err)
	}
	var keys []storedKey
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		keys, err = loadKeys(ctx, tx, user.ID)
		return err
	}); err != nil {
		return nil, err
	}
	cred, err := s.wa.CreateCredential(waUser{user: user, creds: credentials(keys)}, data, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyRefused, err)
	}
	if len(cred.ID) < 16 || len(cred.ID) > 1023 {
		return nil, ErrKeyRefused
	}
	// Only what verifies later sign-ins is kept: the attestation, which
	// may carry certificate chains, is not.
	cred.Attestation = webauthn.CredentialAttestation{}
	return cred, nil
}

// ErrLastKey is returned by RemoveKey for the last key of a user who must
// keep one.
var ErrLastKey = errors.New("last security key")

// RemoveKey deletes one of user's keys. It reports whether it existed.
// With keepLast, the user's last key is not removed (ErrLastKey): the
// count is taken under the user's row lock, as when a key is added, so
// that two removals at once do not take the last two keys.
func (s *Store) RemoveKey(ctx context.Context, user, id uuid.UUID, keepLast bool) (bool, error) {
	var found bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if keepLast {
			if _, err := tx.Exec(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", user); err != nil {
				return err
			}
			var n int
			var mine bool
			if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(id = $2), false)
				FROM user_webauthn_credentials WHERE user_id = $1`, user, id).Scan(&n, &mine); err != nil {
				return err
			}
			if mine && n <= 1 {
				return ErrLastKey
			}
		}
		var name string
		err := tx.QueryRow(ctx, "DELETE FROM user_webauthn_credentials WHERE id = $1 AND user_id = $2 RETURNING name", id, user).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return keyChanged(ctx, tx, user, "remove_key", id, name)
	})
	return found, err
}

// BeginLogin starts checking user's second factor with a key, for the
// partial session session. It returns the options for
// navigator.credentials.get, as JSON.
func (s *Store) BeginLogin(ctx context.Context, user iam.User, session uuid.UUID) ([]byte, error) {
	if s.wa == nil {
		return nil, ErrWebAuthnOff
	}
	var options []byte
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var totp bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL)",
			user.ID).Scan(&totp); err != nil {
			return err
		}
		if !totp {
			return ErrNotEnrolled
		}
		keys, err := loadKeys(ctx, tx, user.ID)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return ErrNoKeys
		}
		assertion, data, err := s.wa.BeginLogin(waUser{user: user, creds: credentials(keys)})
		if err != nil {
			return err
		}
		if options, err = json.Marshal(assertion); err != nil {
			return err
		}
		return putChallenge(ctx, tx, session, "login", data, s.now().Add(ChallengeTTL))
	})
	if err != nil {
		return nil, err
	}
	return options, nil
}

// PrepareLogin checks the authenticator's response to the sign-in begun by
// session. The proof, committed with the new session, uses the challenge
// and records the key's signature counter. A response that does not verify
// (or comes from a key that looks cloned) uses the challenge up and returns
// ErrInvalidCode.
func (s *Store) PrepareLogin(ctx context.Context, user iam.User, session uuid.UUID, response []byte) (Proof, error) {
	if s.wa == nil {
		return Proof{}, ErrWebAuthnOff
	}
	raw, data, err := s.challenge(ctx, session, "login")
	if err != nil {
		return Proof{}, err
	}
	key, next, err := s.verifyLogin(ctx, user, data, response)
	if err != nil {
		if derr := s.dropChallenge(ctx, session, raw); derr != nil {
			return Proof{}, derr
		}
		return Proof{}, err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return Proof{}, err
	}
	return Proof{Method: "webauthn", commit: func(ctx context.Context, tx pgx.Tx) error {
		if err := useChallenge(ctx, tx, session, raw); err != nil {
			return ErrInvalidCode
		}
		// The key must be as it was checked: a concurrent sign-in with
		// the same key, or its removal, fails this one.
		tag, err := tx.Exec(ctx, `UPDATE user_webauthn_credentials SET credential = $3, last_used_at = $4
			WHERE id = $1 AND user_id = $2 AND credential = $5`, key.id, user.ID, b, s.now(), key.raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		return nil
	}}, nil
}

func (s *Store) verifyLogin(ctx context.Context, user iam.User, data webauthn.SessionData, response []byte) (storedKey, *webauthn.Credential, error) {
	if len(response) > maxResponseSize {
		return storedKey{}, nil, ErrInvalidCode
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return storedKey{}, nil, ErrInvalidCode
	}
	var keys []storedKey
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		keys, err = loadKeys(ctx, tx, user.ID)
		return err
	}); err != nil {
		return storedKey{}, nil, err
	}
	cred, err := s.wa.ValidateLogin(waUser{user: user, creds: credentials(keys)}, data, parsed)
	if err != nil || cred.Authenticator.CloneWarning {
		return storedKey{}, nil, ErrInvalidCode
	}
	for _, k := range keys {
		if bytes.Equal(k.cred.ID, cred.ID) {
			return k, cred, nil
		}
	}
	return storedKey{}, nil, ErrInvalidCode
}

func keyChanged(ctx context.Context, tx pgx.Tx, user uuid.UUID, action string, key uuid.UUID, name string) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
		Target: map[string]string{"user_id": user.String()},
		Data: audit.Change("user_mfa", action, user, map[string]any{
			"factor": "webauthn", "key_id": key.String(), "key_name": name}),
	})
}
