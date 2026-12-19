// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package apitoken implements the API tokens of users (EP-IAM-07,
// ADR-0141).
//
// A token is "bos_" followed by 32 random bytes in base64url; the database
// keeps their SHA-256, never the token, which is shown once. A token acts
// as its user and never beyond: each request holds the user's permissions
// of the moment narrowed to the token's scope (authz.TokenScope). It ends
// at its expiry, when revoked, when its user is disabled and when the
// user's password is set again.
package apitoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Prefix starts every token, so that secret scanners recognise them.
const Prefix = "bos_"

// Limits.
const (
	MaxActivePerUser = 50
	MaxLifetime      = 366 * 24 * time.Hour
	MinLifetime      = time.Hour
	MaxNameLength    = 64
	// touchEvery bounds how often the last use of a token is written.
	touchEvery = time.Minute
)

// Errors.
var (
	ErrUnauthenticated = errors.New("invalid API token")
	ErrInvalid         = errors.New("invalid API token request")
	ErrTooMany         = errors.New("too many API tokens")
	ErrNotFound        = errors.New("API token not found")
)

// Token is an API token as listed: never its secret.
type Token struct {
	ID              uuid.UUID
	UserID          uuid.UUID
	Username        string
	Name            string
	Prefix          string
	Preset          string
	Permissions     []authz.Permission
	OrgID           uuid.UUID // uuid.Nil: every organization of the user
	CreatedAt       time.Time
	ExpiresAt       time.Time
	CreatedAddress  string
	LastUsedAt      *time.Time
	LastUsedAddress string
	RevokedAt       *time.Time
}

// Active reports whether the token still authenticates at now.
func (t Token) Active(now time.Time) bool { return t.RevokedAt == nil && t.ExpiresAt.After(now) }

// Scope is the narrowing the token applies to its user's permissions.
func (t Token) Scope() authz.TokenScope {
	return authz.TokenScope{User: t.UserID, All: t.Preset == authz.PresetFull, Permissions: t.Permissions, Org: t.OrgID}
}

// Create describes a new token.
type Create struct {
	Name string
	// Preset is authz.PresetFull, authz.PresetCustom or the name of a
	// ready-made scope (authz.TokenPresets).
	Preset string
	// Permissions are the chosen permissions of a custom token; ignored
	// otherwise.
	Permissions []authz.Permission
	OrgID       uuid.UUID
	ExpiresAt   time.Time
	Address     string
}

// Service manages the tokens.
type Service struct {
	db  *store.DB
	now func() time.Time
}

// New returns a service on db.
func New(db *store.DB) *Service { return &Service{db: db, now: time.Now} }

// ValidName reports whether name may name a token.
func ValidName(name string) bool {
	n := strings.TrimSpace(name)
	return n == name && n != "" && len([]rune(n)) <= MaxNameLength && !strings.ContainsFunc(n, unicode.IsControl)
}

// resolve checks the scope of c and returns its permissions.
func resolve(c Create) ([]authz.Permission, error) {
	switch c.Preset {
	case authz.PresetFull:
		return nil, nil
	case authz.PresetCustom:
		if len(c.Permissions) == 0 {
			return nil, ErrInvalid
		}
		var out []authz.Permission
		for _, p := range c.Permissions {
			if !authz.KnownPermission(p) {
				return nil, ErrInvalid
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
		slices.Sort(out)
		return out, nil
	}
	perms, ok := authz.TokenPresetPermissions(c.Preset)
	if !ok {
		return nil, ErrInvalid
	}
	return perms, nil
}

// Create makes a token for user and returns it with its secret, shown
// once. The organization, when set, must be one the user belongs to.
func (s *Service) Create(ctx context.Context, user iam.User, c Create) (Token, string, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	if !ValidName(c.Name) || c.ExpiresAt.Before(now.Add(MinLifetime)) || c.ExpiresAt.After(now.Add(MaxLifetime)) {
		return Token{}, "", ErrInvalid
	}
	perms, err := resolve(c)
	if err != nil {
		return Token{}, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	secret := Prefix + body
	digest := sha256.Sum256(raw)
	t := Token{
		ID: uuid.New(), UserID: user.ID, Username: user.Username, Name: c.Name, Prefix: body[:8], Preset: c.Preset,
		Permissions: perms, OrgID: c.OrgID, CreatedAt: now, ExpiresAt: c.ExpiresAt.UTC().Truncate(time.Microsecond),
		CreatedAddress: truncate(c.Address, 64),
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		// One creation at a time per user, so that the count holds.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('api_tokens:' || $1::text, 0))", user.ID); err != nil {
			return err
		}
		if c.OrgID != uuid.Nil {
			var member bool
			if err := tx.QueryRow(ctx, `SELECT $1::uuid IN (SELECT bastionos_user_organizations($2))`, c.OrgID, user.ID).Scan(&member); err != nil {
				return err
			}
			if !member {
				return ErrInvalid
			}
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2`,
			user.ID, now).Scan(&n); err != nil {
			return err
		}
		if n >= MaxActivePerUser {
			return ErrTooMany
		}
		if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, preset, permissions, only_org_id,
				created_at, expires_at, created_address)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''))`,
			t.ID, t.UserID, t.Name, t.Prefix, digest[:], t.Preset, authz.PermStrings(t.Permissions), nilIfZero(t.OrgID),
			t.CreatedAt, t.ExpiresAt, t.CreatedAddress); err != nil {
			return err
		}
		return record(ctx, tx, "create", t, map[string]any{
			"name": t.Name, "prefix": t.Prefix, "preset": t.Preset, "permissions": authz.PermStrings(t.Permissions),
			"org_id": orgString(t.OrgID), "expires_at": t.ExpiresAt.Format(time.RFC3339),
		})
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

// Authenticate returns the active token of secret and its user, who must
// be active. Its last use is recorded, at most once a minute.
func (s *Service) Authenticate(ctx context.Context, secret, address string) (Token, iam.User, error) {
	body, ok := strings.CutPrefix(secret, Prefix)
	if !ok {
		return Token{}, iam.User{}, ErrUnauthenticated
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) != 32 {
		return Token{}, iam.User{}, ErrUnauthenticated
	}
	digest := sha256.Sum256(raw)
	now := s.now()
	var t Token
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, selectToken+` WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > $2
			AND u.status = 'active'`, digest[:], now)
		if t, err = scan(row); err != nil {
			return err
		}
		if t.LastUsedAt != nil && now.Sub(*t.LastUsedAt) < touchEvery && t.LastUsedAddress == truncate(address, 64) {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2, last_used_address = NULLIF($3, '') WHERE id = $1`,
			t.ID, now, truncate(address, 64))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Token{}, iam.User{}, ErrUnauthenticated
	} else if err != nil {
		return Token{}, iam.User{}, err
	}
	user, err := iam.New(s.db).GetUser(ctx, t.UserID)
	if errors.Is(err, iam.ErrNotFound) {
		return Token{}, iam.User{}, ErrUnauthenticated
	} else if err != nil {
		return Token{}, iam.User{}, err
	}
	if user.Status != iam.StatusActive {
		return Token{}, iam.User{}, ErrUnauthenticated
	}
	return t, user, nil
}

// List returns the tokens of user, or of every user when user is
// uuid.Nil, newest first. Revoked and expired tokens are listed for 30
// days, so that their owner sees what ended.
func (s *Service) List(ctx context.Context, user uuid.UUID) ([]Token, error) {
	since := s.now().Add(-30 * 24 * time.Hour)
	out := []Token{}
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectToken+` WHERE ($1::uuid IS NULL OR t.user_id = $1)
			AND COALESCE(t.revoked_at, t.expires_at) > $2
			ORDER BY t.created_at DESC, t.id LIMIT 1000`, nilIfZero(user), since)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Token, error) { return scan(r) })
		return err
	})
	return out, err
}

// Revoke revokes token id. owner, when set, must be the token's user (a
// user revoking their own); uuid.Nil lets an administrator revoke any.
// by is the acting user. A token already revoked answers ErrNotFound.
func (s *Service) Revoke(ctx context.Context, id, owner, by uuid.UUID) (Token, error) {
	now := s.now()
	var t Token
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, selectToken+` WHERE t.id = $1 AND t.revoked_at IS NULL AND ($2::uuid IS NULL OR t.user_id = $2)
			FOR UPDATE OF t`, id, nilIfZero(owner))
		var err error
		if t, err = scan(row); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at = $2, revoked_by = $3 WHERE id = $1`, id, now, nilIfZero(by)); err != nil {
			return err
		}
		t.RevokedAt = &now
		return record(ctx, tx, "revoke", t, map[string]any{"name": t.Name, "prefix": t.Prefix, "user_id": t.UserID.String()})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Token{}, ErrNotFound
	}
	return t, err
}

//nolint:gosec // G101: a query, not a credential.
const selectToken = `SELECT t.id, t.user_id, u.username, t.name, t.prefix, t.preset, t.permissions, t.only_org_id, t.created_at,
		t.expires_at, COALESCE(t.created_address, ''), t.last_used_at, COALESCE(t.last_used_address, ''), t.revoked_at
	FROM api_tokens t JOIN users u ON u.id = t.user_id`

func scan(row pgx.Row) (Token, error) {
	var t Token
	var perms []string
	var org *uuid.UUID
	err := row.Scan(&t.ID, &t.UserID, &t.Username, &t.Name, &t.Prefix, &t.Preset, &perms, &org, &t.CreatedAt,
		&t.ExpiresAt, &t.CreatedAddress, &t.LastUsedAt, &t.LastUsedAddress, &t.RevokedAt)
	for _, p := range perms {
		t.Permissions = append(t.Permissions, authz.Permission(p))
	}
	if org != nil {
		t.OrgID = *org
	}
	return t, err
}

func record(ctx context.Context, tx pgx.Tx, action string, t Token, extra map[string]any) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
		Target: map[string]string{"api_token_id": t.ID.String(), "user_id": t.UserID.String()},
		Data:   audit.Change("api_token", action, t.ID, extra),
	})
}

func nilIfZero(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func orgString(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
