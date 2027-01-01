// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// SessionTerminated is audited when an administrator asks for a connection
// to end (EP-SSH-05).
const SessionTerminated = "bastionos.audit.session.terminated/v1"

// ReasonTerminated is the end reason of a connection an administrator
// terminated.
const ReasonTerminated = "terminated"

// MaxTerminateReason bounds the reason an administrator gives.
const MaxTerminateReason = 500

var (
	// ErrNotFound means there is no such connection in the organization.
	ErrNotFound = errors.New("no such connection")
	// ErrInvalidReason means the termination reason is empty, too long or
	// holds control characters.
	ErrInvalidReason = errors.New("invalid termination reason")
)

// Connection is a row of the connection history.
type Connection struct {
	ID            uuid.UUID
	Org           uuid.UUID
	User          uuid.UUID
	Username      string
	Asset         uuid.UUID
	AssetName     string
	Account       uuid.UUID
	AccountName   string
	Protocol      string
	Gateway       string
	ClientAddress string
	Status        string
	Reason        string
	Actions       []string
	AuthorizedAt  time.Time
	ExpiresAt     time.Time
	StartedAt     *time.Time
	EndedAt       *time.Time
	LastSeenAt    *time.Time
	// Termination asked by an administrator, nil when none.
	TerminateRequestedAt *time.Time
	TerminatedBy         *uuid.UUID
	TerminateReason      string
}

// Open reports whether the connection has not ended.
func (c Connection) Open() bool { return c.Status == StatusAuthorized || c.Status == StatusActive }

const connColumns = `c.id, c.org_id, c.user_id, COALESCE(u.username, ''), c.asset_id, COALESCE(a.name, ''), c.account_id,
	COALESCE(ac.username, ''), c.protocol, c.gateway, c.client_address, c.status, c.reason, c.actions, c.authorized_at, c.expires_at,
	c.started_at, c.ended_at, c.last_seen_at, c.terminate_requested_at, c.terminated_by, c.terminate_reason
	FROM connections c
	LEFT JOIN users u ON u.id = c.user_id
	LEFT JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
	LEFT JOIN history_accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id`

func scanConn(row pgx.CollectableRow) (Connection, error) {
	var c Connection
	err := row.Scan(&c.ID, &c.Org, &c.User, &c.Username, &c.Asset, &c.AssetName, &c.Account, &c.AccountName, &c.Protocol,
		&c.Gateway, &c.ClientAddress, &c.Status, &c.Reason, &c.Actions, &c.AuthorizedAt, &c.ExpiresAt, &c.StartedAt, &c.EndedAt,
		&c.LastSeenAt, &c.TerminateRequestedAt, &c.TerminatedBy, &c.TerminateReason)
	return c, err
}

// List returns the organization's connections, newest first (connection
// IDs are time-ordered). open limits it to authorized and active ones, and
// within, when not nil, to the connections of these users (ADR-0069).
func (s *Service) List(ctx context.Context, org uuid.UUID, page iam.Page, open bool, within []uuid.UUID) ([]Connection, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var out []Connection
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+connColumns+`
			WHERE c.org_id = $1 AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR c.id < $2)
			AND (NOT $3 OR c.status IN ('authorized', 'active'))
			AND ($5::uuid[] IS NULL OR c.user_id = ANY($5))
			ORDER BY c.id DESC LIMIT $4`, org, page.After, open, limit+1, within)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanConn)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}

// Own returns the open connections of user in org, newest first, at most
// 50: those the user may share (ADR-0037).
func (s *Service) Own(ctx context.Context, org, user uuid.UUID) ([]Connection, error) {
	var out []Connection
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+connColumns+`
			WHERE c.org_id = $1 AND c.user_id = $2 AND c.status IN ('authorized', 'active')
			ORDER BY c.id DESC LIMIT 50`, org, user)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanConn)
		return err
	})
	return out, err
}

// Get returns one connection of the organization.
func (s *Service) Get(ctx context.Context, org, id uuid.UUID) (Connection, error) {
	var c Connection
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+connColumns+" WHERE c.org_id = $1 AND c.id = $2", org, id)
		if err != nil {
			return err
		}
		c, err = pgx.CollectExactlyOneRow(rows, scanConn)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

// Owner returns the user of a connection of the organization: whose
// session it is, to check it against a supervision scope (ADR-0069).
func (s *Service) Owner(ctx context.Context, org, id uuid.UUID) (uuid.UUID, error) {
	var user uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT user_id FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&user)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	return user, err
}

// ShareOwner returns the user of the connection an invitation is to.
func (s *Service) ShareOwner(ctx context.Context, org, share uuid.UUID) (uuid.UUID, error) {
	var user uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT c.user_id FROM connection_shares sh
			JOIN connections c ON c.org_id = sh.org_id AND c.id = sh.connection_id
			WHERE sh.org_id = $1 AND sh.id = $2`, org, share).Scan(&user)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrShareNotFound
	}
	return user, err
}

// ValidTerminateReason reports whether an administrator's reason is
// acceptable: 1 to MaxTerminateReason characters, no control character.
func ValidTerminateReason(r string) bool {
	if strings.TrimSpace(r) == "" || utf8.RuneCountInString(r) > MaxTerminateReason || !utf8.ValidString(r) {
		return false
	}
	return strings.IndexFunc(r, unicode.IsControl) < 0
}

// Terminate records an administrator's request to end an open connection,
// and audits it. The gateway that holds the connection closes it at its
// next heartbeat. Asking again for a connection already being terminated
// returns it unchanged; an ended connection answers ErrState.
func (s *Service) Terminate(ctx context.Context, org, id uuid.UUID, by iam.User, reason string) (Connection, error) {
	if !ValidTerminateReason(reason) {
		return Connection{}, ErrInvalidReason
	}
	reason = strings.TrimSpace(reason)
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var requested *time.Time
		var c conn
		err := tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at, started_at, terminate_requested_at
			FROM connections WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).
			Scan(&c.user, &c.asset, &c.account, &c.protocol, &status, &c.expiresAt, &c.startedAt, &requested)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if status != StatusAuthorized && status != StatusActive {
			return ErrState
		}
		if requested != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE connections SET terminate_requested_at = $3, terminated_by = $4, terminate_reason = $5
			WHERE org_id = $1 AND id = $2`, org, id, s.now(), by.ID, reason); err != nil {
			return err
		}
		ev := s.sessionEvent(ctx, tx, SessionTerminated, org, id, c, audit.Success, map[string]any{"reason": reason})
		// The administrator acts; the user whose session ends is the subject.
		ev.Data["user_id"] = c.user.String()
		if ev.Actor != nil && ev.Actor.Display != "" {
			ev.Data["username"] = ev.Actor.Display
		}
		actor := audit.UserActor(by.ID, by.Username)
		ev.Actor = &actor
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return Connection{}, err
	}
	return s.Get(ctx, org, id)
}

// Heartbeat records that the gateway still holds the connection and tells
// it whether the connection must end: an administrator asked for it, its
// time is over, the access that authorized it was revoked, or its scope
// is frozen.
func (s *Service) Heartbeat(ctx context.Context, org, id uuid.UUID, gateway string) (terminate bool, err error) {
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.status != StatusAuthorized && c.status != StatusActive {
			return ErrState
		}
		now := s.now()
		var authorized time.Time
		var seen *time.Time
		if err := tx.QueryRow(ctx, "SELECT authorized_at, last_seen_at FROM connections WHERE org_id = $1 AND id = $2", org, id).
			Scan(&authorized, &seen); err != nil {
			return err
		}
		var requested *time.Time
		var policies []uuid.UUID
		var actions []string
		var client string
		var relayed bool
		if err := tx.QueryRow(ctx, `UPDATE connections SET last_seen_at = $3 WHERE org_id = $1 AND id = $2
			RETURNING terminate_requested_at, policies, actions, client_address, relay_id IS NOT NULL`, org, id, now).
			Scan(&requested, &policies, &actions, &client, &relayed); err != nil {
			return err
		}
		// The gateway ends the connection at its expiry by itself; this
		// holds even if it does not.
		if requested != nil || !now.Before(c.expiresAt) {
			terminate = true
			return nil
		}
		// The access that authorized the connection is gone (ADR-0005): the
		// connection ends with it rather than at its expiry. A connection
		// authorized by no policy is not one of the access policies'.
		if len(policies) > 0 {
			// At every heartbeat, the cheap check: a revoked grant, a
			// deleted or disabled policy, an allow that ended.
			holds, err := access.HoldsTx(ctx, tx, org, policies, now)
			if err != nil {
				return err
			}
			// Every RecheckInterval, and at the first heartbeat, the
			// decision itself: a policy turned into a deny or narrowed,
			// a new deny, a user taken out of a group or disabled all
			// end the connection once it would no longer be authorized
			// with the actions it has.
			if holds && recheckDue(authorized, seen, now) {
				req := access.Request{User: c.user, Account: c.account, Protocol: c.protocol, At: now}
				// As at authorization: an address a relay vouched for is
				// unknown.
				if a, err := netip.ParseAddr(client); err == nil && !relayed {
					req.SourceIP = a
				}
				d, err := access.DecideTx(ctx, tx, org, req)
				switch {
				case errors.Is(err, pgx.ErrNoRows):
					holds = false
				case err != nil:
					return err
				default:
					holds = d.Allowed
					for _, a := range actions {
						holds = holds && slices.Contains(d.Actions, a)
					}
				}
			}
			if !holds {
				terminate = true
				return nil
			}
		}
		// Panic mode (ADR-0046): a connection in a frozen scope ends, even
		// one authorized in the instant before the freeze.
		terminate, err = panicmode.FrozenTx(ctx, tx, org, c.user, c.asset)
		return err
	})
	return terminate, err
}

// RecheckInterval is how often a heartbeat decides again whether the
// connection is still allowed.
const RecheckInterval = 30 * time.Second

// recheckDue reports whether a heartbeat at now, after the one at seen,
// is the first of a new RecheckInterval of the connection: no state is
// kept for it.
func recheckDue(authorized time.Time, seen *time.Time, now time.Time) bool {
	return seen == nil || now.Sub(authorized)/RecheckInterval != seen.Sub(authorized)/RecheckInterval
}

// DayCount is the connections authorized on one calendar day.
type DayCount struct {
	Day         time.Time // midnight in the requested location
	Connections int
	Failed      int
}

// AssetCount is the connections to one asset.
type AssetCount struct {
	Asset       uuid.UUID
	AssetName   string
	Connections int
}

// Activity is the organization's connection activity over a period.
type Activity struct {
	Days  []DayCount // oldest first, every day of the period
	Top   []AssetCount
	Users int
	Open  int
}

// MaxActivityDays bounds the period of Activity.
const MaxActivityDays = 31

// Activity counts the connections authorized over the last days days,
// today included, per calendar day in loc, with the most used assets (at
// most 6), the distinct users and the connections open now. within, when
// not nil, counts the connections of these users only (ADR-0069).
func (s *Service) Activity(ctx context.Context, org uuid.UUID, days int, loc *time.Location, now time.Time, within []uuid.UUID) (Activity, error) {
	days = max(1, min(days, MaxActivityDays))
	y, m, d := now.In(loc).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, loc)
	from := today.AddDate(0, 0, -(days - 1))
	out := Activity{Days: make([]DayCount, days)}
	for i := range out.Days {
		out.Days[i].Day = from.AddDate(0, 0, i)
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.authorized_at, c.status = 'failed' FROM connections c
			WHERE c.org_id = $1 AND c.authorized_at >= $2 AND ($3::uuid[] IS NULL OR c.user_id = ANY($3))`, org, from, within)
		if err != nil {
			return err
		}
		var at time.Time
		var failed bool
		_, err = pgx.ForEachRow(rows, []any{&at, &failed}, func() error {
			ay, am, ad := at.In(loc).Date()
			day := time.Date(ay, am, ad, 0, 0, 0, 0, loc)
			for i := range out.Days {
				if out.Days[i].Day.Equal(day) {
					out.Days[i].Connections++
					if failed {
						out.Days[i].Failed++
					}
					break
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT c.asset_id, COALESCE(a.name, ''), count(*) FROM connections c
			LEFT JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
			WHERE c.org_id = $1 AND c.authorized_at >= $2 AND ($3::uuid[] IS NULL OR c.user_id = ANY($3))
			GROUP BY c.asset_id, a.name ORDER BY count(*) DESC, a.name LIMIT 6`, org, from, within)
		if err != nil {
			return err
		}
		if out.Top, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AssetCount, error) {
			var a AssetCount
			return a, r.Scan(&a.Asset, &a.AssetName, &a.Connections)
		}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT
			(SELECT count(DISTINCT user_id) FROM connections WHERE org_id = $1 AND authorized_at >= $2
				AND ($3::uuid[] IS NULL OR user_id = ANY($3))),
			(SELECT count(*) FROM connections WHERE org_id = $1 AND status IN ('authorized', 'active')
				AND ($3::uuid[] IS NULL OR user_id = ANY($3)))`, org, from, within).
			Scan(&out.Users, &out.Open)
	})
	return out, err
}

// connFrozen reports whether a connection, or the user who would watch or
// join it, is in a frozen scope (ADR-0046): no live view and no shared
// control of it then.
func connFrozen(ctx context.Context, tx pgx.Tx, org, id, viewer uuid.UUID) (bool, error) {
	var user, asset uuid.UUID
	if err := tx.QueryRow(ctx, "SELECT user_id, asset_id FROM connections WHERE org_id = $1 AND id = $2", org, id).
		Scan(&user, &asset); err != nil {
		return false, err
	}
	if frozen, err := panicmode.FrozenTx(ctx, tx, org, user, asset); err != nil || frozen {
		return frozen, err
	}
	return panicmode.FrozenTx(ctx, tx, org, viewer, uuid.Nil)
}
