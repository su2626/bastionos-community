// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package radius

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// SettingsChanged is the audit schema of a change of the settings. The
// shared secret is never in it, only whether it changed.
const SettingsChanged = "bastionos.audit.installation.radius_changed/v1"

// Bounds of the settings, matching the API contract.
const (
	MaxServers     = 3
	MinTimeout     = 1
	MaxTimeout     = 30
	maxSecret      = 128
	minSecret      = 16
	maxNASID       = 64
	AttrUsername   = "username"
	AttrEmail      = "email"
	defaultTimeout = 5
)

// ErrInvalidSettings is a value out of bounds, or settings that cannot be
// turned on (no server, no shared secret).
var ErrInvalidSettings = errors.New("radius: invalid settings")

// ErrSecretRequired is a change that names another server without giving
// the shared secret again: the stored one stays with its servers.
var ErrSecretRequired = errors.New("radius: another server needs the shared secret again")

// ErrUnavailable is returned when the shared secret cannot be sealed or opened.
var ErrUnavailable = errors.New("radius: the secret sealer is unavailable")

// Sealer encrypts the shared secret: the sealer of the TOTP seeds.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext []byte) (string, error)
	Decrypt(ctx context.Context, ciphertext string) ([]byte, error)
}

// Settings are the RADIUS settings of the installation.
type Settings struct {
	Enabled        bool
	Servers        []string // host:port
	HasSecret      bool
	NASIdentifier  string
	TimeoutSeconds int
	// UserAttribute is what is sent as User-Name: the BastionOS user
	// name or the e-mail address.
	UserAttribute string
	UpdatedAt     *time.Time
	UpdatedByName string
	ciphertext    string
}

// Update is a change of the settings. A nil Secret keeps the stored one.
type Update struct {
	Enabled        bool
	Servers        []string
	Secret         *string
	NASIdentifier  string
	TimeoutSeconds int
	UserAttribute  string
}

// Store keeps the settings and checks codes.
type Store struct {
	// Send sends a code to the servers: the Enterprise build's RADIUS
	// client. Nil (Community build), every code is refused as unavailable.
	Send func(ctx context.Context, cfg Config, user, code string) error

	db   *store.DB
	seal Sealer
	now  func() time.Time

	mu      sync.Mutex
	at      time.Time
	enabled bool
}

// New returns a store.
func New(db *store.DB, seal Sealer) *Store {
	return &Store{db: db, seal: seal, now: func() time.Time { return time.Now().UTC() }}
}

// sealed binds the secret to its use: a TOTP seed's ciphertext copied
// here does not open as a secret.
const sealPrefix = "bastionos-radius-secret:"

// Settings returns the settings.
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = settingsTx(ctx, tx)
		return err
	})
	return out, err
}

func settingsTx(ctx context.Context, tx pgx.Tx) (Settings, error) {
	var out Settings
	var ct, by *string
	err := tx.QueryRow(ctx, `SELECT r.enabled, r.servers, r.secret_ciphertext, r.nas_identifier, r.timeout_seconds,
			r.user_attribute, r.updated_at, u.username
		FROM radius_settings r LEFT JOIN users u ON u.id = r.updated_by`).
		Scan(&out.Enabled, &out.Servers, &ct, &out.NASIdentifier, &out.TimeoutSeconds, &out.UserAttribute, &out.UpdatedAt, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{Servers: []string{}, NASIdentifier: "bastionos", TimeoutSeconds: defaultTimeout, UserAttribute: AttrUsername}, nil
	}
	if ct != nil {
		out.ciphertext, out.HasSecret = *ct, true
	}
	if by != nil {
		out.UpdatedByName = *by
	}
	if out.Servers == nil {
		out.Servers = []string{}
	}
	return out, err
}

// validate checks u and returns its servers as host:port.
func (u Update) validate() ([]string, error) {
	if len(u.Servers) > MaxServers || u.TimeoutSeconds < MinTimeout || u.TimeoutSeconds > MaxTimeout ||
		(u.UserAttribute != AttrUsername && u.UserAttribute != AttrEmail) {
		return nil, ErrInvalidSettings
	}
	nas := u.NASIdentifier
	if nas == "" || len(nas) > maxNASID || !utf8.ValidString(nas) || strings.ContainsFunc(nas, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, ErrInvalidSettings
	}
	if u.Secret != nil {
		sec := *u.Secret
		if len(sec) < minSecret || len(sec) > maxSecret || strings.ContainsRune(sec, 0) {
			return nil, ErrInvalidSettings
		}
	}
	servers := make([]string, 0, len(u.Servers))
	for _, v := range u.Servers {
		hp, err := SplitServer(v)
		if err != nil || slices.Contains(servers, hp) {
			return nil, ErrInvalidSettings
		}
		servers = append(servers, hp)
	}
	return servers, nil
}

// Set changes the settings; by is the administrator. The shared secret is
// sealed before the transaction (the sealer may be OpenBao).
func (s *Store) Set(ctx context.Context, u Update, by iam.User) (Settings, error) {
	servers, err := u.validate()
	if err != nil {
		return Settings{}, err
	}
	var ct *string
	if u.Secret != nil {
		if s.seal == nil {
			return Settings{}, ErrUnavailable
		}
		c, err := s.seal.Encrypt(ctx, append([]byte(sealPrefix), *u.Secret...))
		if err != nil {
			return Settings{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		ct = &c
	}
	var out Settings
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM radius_settings FOR UPDATE"); err != nil {
			return err
		}
		prev, err := settingsTx(ctx, tx)
		if err != nil {
			return err
		}
		if ct == nil && prev.HasSecret && slices.ContainsFunc(servers, func(v string) bool { return !slices.Contains(prev.Servers, v) }) {
			return ErrSecretRequired
		}
		if u.Enabled && (len(servers) == 0 || (ct == nil && !prev.HasSecret)) {
			return ErrInvalidSettings
		}
		if _, err := tx.Exec(ctx, `UPDATE radius_settings SET enabled = $1, servers = $2,
				secret_ciphertext = COALESCE($3, secret_ciphertext), nas_identifier = $4, timeout_seconds = $5,
				user_attribute = $6, updated_by = $7, updated_at = $8`,
			u.Enabled, servers, ct, u.NASIdentifier, u.TimeoutSeconds, u.UserAttribute, by.ID, s.now()); err != nil {
			return err
		}
		data := map[string]any{}
		diff := func(k string, from, to any, same bool) {
			if !same {
				data[k] = map[string]any{"from": from, "to": to}
			}
		}
		diff("enabled", prev.Enabled, u.Enabled, prev.Enabled == u.Enabled)
		diff("servers", prev.Servers, servers, slices.Equal(prev.Servers, servers))
		diff("nas_identifier", prev.NASIdentifier, u.NASIdentifier, prev.NASIdentifier == u.NASIdentifier)
		diff("timeout_seconds", prev.TimeoutSeconds, u.TimeoutSeconds, prev.TimeoutSeconds == u.TimeoutSeconds)
		diff("user_attribute", prev.UserAttribute, u.UserAttribute, prev.UserAttribute == u.UserAttribute)
		if ct != nil {
			data["secret_changed"] = true
		}
		if len(data) > 0 {
			actor := audit.UserActor(by.ID, by.Username)
			if err := audit.Append(ctx, tx, audit.Event{Schema: SettingsChanged, Org: store.SystemOrgID, Actor: &actor,
				Target: map[string]string{"settings": "radius"}, Outcome: audit.Success, Data: data}); err != nil {
				return err
			}
		}
		out, err = settingsTx(ctx, tx)
		return err
	})
	if err != nil {
		return Settings{}, err
	}
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
	return out, nil
}

// cache is how long Active keeps its answer: every sign-in asks.
const cache = 5 * time.Second

// Active reports whether RADIUS is the second factor now: turned on. The
// license is not asked: once it stops opening RADIUS, the settings can only
// be turned off, and the second factor stays asked until they are. A
// license that ends never lets a password alone in (ADR-0102).
func (s *Store) Active(ctx context.Context) (bool, error) {
	if s == nil {
		return false, nil
	}
	s.mu.Lock()
	if !s.at.IsZero() && s.now().Sub(s.at) < cache {
		on := s.enabled
		s.mu.Unlock()
		return on, nil
	}
	s.mu.Unlock()
	var on bool
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT enabled FROM radius_settings").Scan(&on)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		return false, err
	}
	s.mu.Lock()
	s.at, s.enabled = s.now(), on
	s.mu.Unlock()
	return on, nil
}

// Check sends user's code to the servers. It returns nil when accepted,
// ErrRejected, ErrChallenge, ErrUnreachable, ErrInvalid or ErrUnavailable
// otherwise. The caller checks Active first.
func (s *Store) Check(ctx context.Context, user iam.User, code string) error {
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	if !st.Enabled || !st.HasSecret {
		return ErrUnreachable
	}
	secret, err := s.secret(ctx, st.ciphertext)
	if err != nil {
		return err
	}
	name := user.Username
	if st.UserAttribute == AttrEmail {
		name = user.Email
	}
	if s.Send == nil {
		return ErrUnavailable
	}
	return s.Send(ctx, Config{Servers: st.Servers, Secret: secret, NASIdentifier: st.NASIdentifier,
		Timeout: time.Duration(st.TimeoutSeconds) * time.Second}, name, code)
}

func (s *Store) secret(ctx context.Context, ct string) ([]byte, error) {
	if s.seal == nil {
		return nil, ErrUnavailable
	}
	p, err := s.seal.Decrypt(ctx, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	secret, ok := bytes.CutPrefix(p, []byte(sealPrefix))
	if !ok || len(secret) == 0 {
		return nil, ErrUnavailable
	}
	return secret, nil
}
