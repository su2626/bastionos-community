// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Between two runs, the users who are using BastionOS are asked about, each
// minute (ADR-0029, amended 2026-12-30): one the directory no longer holds,
// or holds disabled or expired, is disabled as a run would, which ends
// their sessions and tokens. A run may be hours away, or never scheduled.

// recheckTimeout bounds the check of one directory.
const recheckTimeout = 20 * time.Second

// recheckBatch is how many users one search asks for.
const recheckBatch = 100

// StateReader is a Source that also tells the state of some users.
type StateReader interface {
	// States returns, by external ID, the users of ids found in the
	// directory's user scope. When it finds none, it makes sure that the
	// scope still answers, and fails otherwise.
	States(ctx context.Context, ids []string) (map[string]Entry, error)
}

// States implements StateReader.
func (s *ldapSource) States(ctx context.Context, ids []string) (map[string]Entry, error) {
	d := s.d
	attrs := []string{d.IDAttribute, d.UsernameAttribute, "nsAccountLock"}
	if d.Flavor == FlavorActiveDirectory {
		attrs = append([]string{d.IDAttribute, d.UsernameAttribute}, adStateAttributes...)
	}
	out := map[string]Entry{}
	defer s.watch(ctx)()
	for batch := range slices.Chunk(ids, recheckBatch) {
		var f strings.Builder
		for _, id := range batch {
			f.WriteString(idFilter(d.IDAttribute, id))
		}
		entries, err := s.search(ctx, d.UserBaseDN, "(&"+d.UserFilter+"(|"+f.String()+"))", attrs)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			u := userEntry(d, e)
			out[u.ExternalID] = u
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	// A filter or a base that no longer matches anyone looks like everybody
	// leaving.
	res, err := s.conn.Search(ldap.NewSearchRequest(d.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1,
		int(recheckTimeout/time.Second), false, d.UserFilter, []string{d.IDAttribute}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, describe("search", err)
	}
	if err == nil && len(res.Entries) == 0 {
		return nil, fail("EMPTY_RESULT", "the directory returned no user")
	}
	return out, nil
}

// inUse returns the active users of the directory who hold something that
// works without their password: a session, an API or database token, or an
// open connection.
func (s *Store) inUse(ctx context.Context, org, id uuid.UUID) (map[string]uuid.UUID, error) {
	out := map[string]uuid.UUID{}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT l.external_id, u.id FROM directory_users l JOIN users u ON u.id = l.user_id
			WHERE l.org_id = $1 AND l.directory_id = $2 AND l.released_at IS NULL AND u.status = 'active' AND (
				EXISTS (SELECT 1 FROM sessions x WHERE x.user_id = u.id AND x.revoked_at IS NULL AND x.expires_at > $3 AND x.idle_expires_at > $3)
				OR EXISTS (SELECT 1 FROM api_tokens x WHERE x.user_id = u.id AND x.revoked_at IS NULL AND x.expires_at > $3)
				OR EXISTS (SELECT 1 FROM database_tokens x WHERE x.org_id = $1 AND x.user_id = u.id AND x.revoked_at IS NULL AND x.expires_at > $3)
				OR EXISTS (SELECT 1 FROM connections x WHERE x.org_id = $1 AND x.user_id = u.id AND x.status = 'active'))`, org, id, now())
		if err != nil {
			return err
		}
		var ext string
		var user uuid.UUID
		_, err = pgx.ForEachRow(rows, []any{&ext, &user}, func() error {
			out[ext] = user
			return nil
		})
		return err
	})
	return out, err
}

// Recheck asks the directory about its users who are using BastionOS, and
// disables those it no longer accepts. It returns how many. The directory
// is not contacted when nobody is.
func (s *Store) Recheck(ctx context.Context, org, id uuid.UUID) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()
	d, err := s.Get(ctx, org, id)
	if err != nil {
		return 0, err
	}
	if d.Status != iam.StatusActive {
		return 0, ErrDisabled
	}
	using, err := s.inUse(ctx, org, id)
	if err != nil || len(using) == 0 {
		return 0, err
	}
	pw, err := s.bindPassword(ctx, d)
	if err != nil {
		return 0, err
	}
	src, err := s.Dial(ctx, s.located(d), pw)
	if err != nil {
		return 0, err
	}
	defer func() { _ = src.Close() }()
	r, ok := src.(StateReader)
	if !ok {
		return 0, errors.New("the source tells no state")
	}
	ids := make([]string, 0, len(using))
	for ext := range using {
		ids = append(ids, ext)
	}
	slices.Sort(ids)
	states, err := r.States(ctx, ids)
	if err != nil {
		return 0, err
	}
	var gone []uuid.UUID
	for _, ext := range ids {
		if e, found := states[ext]; !found || e.Disabled {
			gone = append(gone, using[ext])
		}
	}
	if len(gone) == 0 {
		return 0, nil
	}
	if len(gone) > guardMin && float64(len(gone)) > guardShare*float64(len(using)) {
		return 0, fail("MASS_DISABLE", "more than half of the connected users would be disabled; nothing was changed")
	}
	done := 0
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('bastionos:directory:' || $1::text))", id).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrBusy // a run is applying what it read: it decides
		}
		admins, err := lockSystemAdmins(ctx, tx, org)
		if err != nil {
			return err
		}
		remaining, t := len(admins), now()
		for _, user := range gone {
			var active bool
			if err := tx.QueryRow(ctx, "SELECT status = 'active' FROM users WHERE id = $1 FOR UPDATE", user).Scan(&active); err != nil {
				return err
			}
			if !active {
				continue
			}
			if admins[user] {
				if remaining <= 1 {
					continue // the run records the conflict
				}
				remaining--
			}
			if err := setStatus(ctx, tx, user, iam.StatusDisabled, t); err != nil {
				return err
			}
			done++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return done, nil
}

// recheckAll runs Recheck on every active directory. A failure is logged
// once until the directory answers again: the directory's own runs report
// it too.
func (s *Store) recheckAll(ctx context.Context, failing map[uuid.UUID]bool) {
	list, err := s.directories(ctx, "")
	if err != nil {
		if ctx.Err() == nil {
			s.log(ctx, "listing directories to check failed", "error", err)
		}
		return
	}
	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		n, err := s.Recheck(ctx, d[0], d[1])
		switch {
		case errors.Is(err, ErrBusy), errors.Is(err, ErrDisabled), errors.Is(err, ErrNotFound):
		case err != nil:
			if !failing[d[1]] {
				failing[d[1]] = true
				s.log(ctx, "checking the connected users of a directory failed", "directory", d[1].String(), "error", err)
			}
		default:
			delete(failing, d[1])
			if n > 0 {
				s.log(ctx, "users the directory no longer accepts were disabled", "directory", d[1].String(), "users", n)
			}
		}
	}
}
