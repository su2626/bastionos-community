// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Live monitoring (ADR-0036). An administrator with sessions:monitor asks,
// with a reason, to watch an open connection; the console gets a ticket,
// which the gateway that holds the connection redeems once. The view is
// audited when it starts and when it ends, and checked again at each of
// the gateway's heartbeats.

// Audit events of live monitoring.
const (
	SessionMonitored    = "bastionos.audit.session.monitor.started/v1"
	SessionMonitorEnded = "bastionos.audit.session.monitor.ended/v1"
	MonitorTicketTTL    = TicketTTL
)

// Errors of live monitoring.
var (
	// ErrMonitorElsewhere is a ticket redeemed by a gateway that does not
	// hold the connection.
	ErrMonitorElsewhere = errors.New("the connection is held by another gateway")
	// ErrMonitorNotFound is an unknown, ended or revoked monitor.
	ErrMonitorNotFound = errors.New("monitor not found")
)

// MonitorTicket is what the console presents to the gateway.
type MonitorTicket struct {
	ID        uuid.UUID
	Token     string
	ExpiresAt time.Time
}

// Monitor is a redeemed live view.
type Monitor struct {
	ID         uuid.UUID
	Org        uuid.UUID
	Connection uuid.UUID
	User       uuid.UUID
	Username   string
	Session    uuid.UUID
	ExpiresAt  time.Time // the connection's
	// Relay is the peer URL of the replica that holds the connection when
	// another replica redeemed the ticket (ADR-0038).
	Relay string
}

// Caller is the gateway replica asking: its mTLS identity, and its
// instance name among the replicas that share it (ADR-0038).
type Caller struct {
	Gateway, Instance string
}

// holder checks that caller may serve a view of a connection held by
// gateway, instance (at peer), and returns the peer URL to relay to when
// another replica holds it.
func (c Caller) holder(gateway, instance, peer string) (string, error) {
	switch {
	case gateway != c.Gateway:
		return "", ErrMonitorElsewhere
	case instance == "" || instance == c.Instance:
		return "", nil
	case peer == "":
		return "", ErrMonitorElsewhere
	}
	return peer, nil
}

// CreateMonitorTicket gives by, in session, a ticket to watch connection
// id of org, which must be an open SSH connection. The caller checked
// sessions:monitor.
func (s *Service) CreateMonitorTicket(ctx context.Context, org, id uuid.UUID, by iam.User, session uuid.UUID, reason string,
	client netip.Addr) (MonitorTicket, error) {
	if !ValidTerminateReason(reason) {
		return MonitorTicket{}, ErrInvalidReason
	}
	reason = strings.TrimSpace(reason)
	secret, digest, err := ticketSecret()
	if err != nil {
		return MonitorTicket{}, err
	}
	now := s.now()
	t := MonitorTicket{ID: uuid.Must(uuid.NewV7()), ExpiresAt: now.Add(MonitorTicketTTL)}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var status, protocol string
		err := tx.QueryRow(ctx, "SELECT status, protocol FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&status, &protocol)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if status != StatusActive || !isShell(protocol) {
			return ErrState
		}
		_, err = tx.Exec(ctx, `INSERT INTO connection_monitors (id, org_id, connection_id, user_id, session_id, reason, token_hash,
				client_address, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			t.ID, org, id, by.ID, session, reason, digest, addr(client), now, t.ExpiresAt)
		return err
	})
	if err != nil {
		return MonitorTicket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return t, nil
}

// RedeemMonitor starts the live view of a ticket for gateway, which must
// hold the connection, once. The caller checks the session and the
// permission (Monitor.User, Monitor.Session) before Start.
func (s *Service) RedeemMonitor(ctx context.Context, token string, gw Caller) (Monitor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 16+32 {
		return Monitor{}, ErrTicketInvalid
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return Monitor{}, ErrTicketInvalid
	}
	digest := sha256.Sum256(raw[16:])
	m := Monitor{Org: org}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var held, instance, peer, status string
		err := tx.QueryRow(ctx, `UPDATE connection_monitors mo SET started_at = $3, gateway = $4
			FROM connections c
			WHERE mo.org_id = $1 AND mo.token_hash = $2 AND mo.started_at IS NULL AND mo.expires_at > $3
			  AND c.org_id = mo.org_id AND c.id = mo.connection_id
			RETURNING mo.id, mo.connection_id, mo.user_id, mo.session_id, c.expires_at, coalesce(c.gateway, ''),
			  coalesce(c.gateway_instance, ''), coalesce(c.gateway_peer, ''), c.status`,
			org, digest[:], s.now(), gw.Gateway).Scan(&m.ID, &m.Connection, &m.User, &m.Session, &m.ExpiresAt, &held,
			&instance, &peer, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTicketInvalid
		} else if err != nil {
			return err
		}
		if status != StatusActive {
			return ErrState
		}
		if frozen, err := connFrozen(ctx, tx, org, m.Connection, m.User); err != nil || frozen {
			if err == nil {
				err = ErrState
			}
			return err
		}
		m.Relay, err = gw.holder(held, instance, peer)
		return err
	})
	if err != nil {
		return Monitor{}, err
	}
	return m, nil
}

// StartMonitor audits the start of a live view the caller allowed.
func (s *Service) StartMonitor(ctx context.Context, m Monitor, by iam.User) error {
	return s.monitorEvent(ctx, m, by, SessionMonitored, "", audit.Success)
}

// CancelMonitor ends a view that was redeemed but not allowed.
func (s *Service) CancelMonitor(ctx context.Context, m Monitor, reason string) error {
	return s.db.InOrg(ctx, m.Org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE connection_monitors SET ended_at = $3, end_reason = $4
			WHERE org_id = $1 AND id = $2 AND ended_at IS NULL`, m.Org, m.ID, s.now(), reason)
		return err
	})
}

// GetMonitor returns a started view held by gateway: not ended, unless
// ended is true.
func (s *Service) GetMonitor(ctx context.Context, org, id uuid.UUID, gateway string, ended bool) (Monitor, error) {
	m := Monitor{ID: id, Org: org}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT mo.connection_id, mo.user_id, mo.session_id, c.expires_at, c.status
			FROM connection_monitors mo JOIN connections c ON c.org_id = mo.org_id AND c.id = mo.connection_id
			WHERE mo.org_id = $1 AND mo.id = $2 AND mo.gateway = $3 AND mo.started_at IS NOT NULL AND (mo.ended_at IS NULL OR $4)`,
			org, id, gateway, ended).Scan(&m.Connection, &m.User, &m.Session, &m.ExpiresAt, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMonitorNotFound
		}
		if err == nil && status != StatusActive {
			return ErrState
		}
		return err
	})
	return m, err
}

// EndMonitor records and audits the end of a live view, once.
func (s *Service) EndMonitor(ctx context.Context, m Monitor, by iam.User, reason string) error {
	if !validEndReason(reason) {
		reason = "ended"
	}
	return s.monitorEvent(ctx, m, by, SessionMonitorEnded, reason, audit.Success)
}

func (s *Service) monitorEvent(ctx context.Context, m Monitor, by iam.User, schema, reason, outcome string) error {
	return s.db.InOrg(ctx, m.Org, func(tx pgx.Tx) error {
		var c conn
		var why string
		err := tx.QueryRow(ctx, `SELECT c.user_id, c.asset_id, c.account_id, c.protocol, c.expires_at, c.started_at, mo.reason
			FROM connection_monitors mo JOIN connections c ON c.org_id = mo.org_id AND c.id = mo.connection_id
			WHERE mo.org_id = $1 AND mo.id = $2`, m.Org, m.ID).Scan(&c.user, &c.asset, &c.account, &c.protocol, &c.expiresAt, &c.startedAt, &why)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMonitorNotFound
		} else if err != nil {
			return err
		}
		data := map[string]any{"monitor_id": m.ID.String(), "reason": why}
		if reason != "" {
			tag, err := tx.Exec(ctx, `UPDATE connection_monitors SET ended_at = $3, end_reason = $4
				WHERE org_id = $1 AND id = $2 AND ended_at IS NULL`, m.Org, m.ID, s.now(), reason)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil // already ended
			}
			data["end_reason"] = reason
		}
		ev := s.sessionEvent(ctx, tx, schema, m.Org, m.Connection, c, outcome, data)
		// The watcher acts; the user watched is the subject.
		ev.Data["user_id"] = c.user.String()
		if ev.Actor != nil && ev.Actor.Display != "" {
			ev.Data["username"] = ev.Actor.Display
		}
		actor := audit.UserActor(by.ID, by.Username)
		ev.Actor = &actor
		ev.SessionID = m.Session.String()
		return audit.Append(ctx, tx, ev)
	})
}

func validEndReason(r string) bool {
	if r == "" || len(r) > 64 {
		return false
	}
	for _, c := range r {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// View kinds relayed between gateway replicas (ADR-0038).
const (
	ViewMonitor = "monitor"
	ViewJoin    = "join"
)

// RelayedView is a view another replica serves, of a connection holder
// holds.
type RelayedView struct {
	Connection uuid.UUID
	ExpiresAt  time.Time
	Guest      uuid.UUID // the invitee of a join; Nil for a monitor
}

// RelayView checks that the view kind id of org was started by a replica
// of holder's gateway, is not ended, and watches an active connection
// holder's instance holds: the holder then serves it to that replica.
func (s *Service) RelayView(ctx context.Context, org uuid.UUID, kind string, id uuid.UUID, holder Caller) (RelayedView, error) {
	var v RelayedView
	if holder.Instance == "" {
		return v, ErrMonitorElsewhere
	}
	var q string
	switch kind {
	case ViewMonitor:
		q = `SELECT mo.connection_id, c.expires_at, NULL::uuid, coalesce(mo.gateway, '') FROM connection_monitors mo
			JOIN connections c ON c.org_id = mo.org_id AND c.id = mo.connection_id
			WHERE mo.org_id = $1 AND mo.id = $2 AND mo.started_at IS NOT NULL AND mo.ended_at IS NULL
			  AND c.status = 'active' AND c.gateway = $3 AND c.gateway_instance = $4`
	case ViewJoin:
		q = `SELECT j.connection_id, least(sh.expires_at, c.expires_at), j.user_id, coalesce(j.gateway, '') FROM connection_share_joins j
			JOIN connection_shares sh ON sh.org_id = j.org_id AND sh.id = j.share_id
			JOIN connections c ON c.org_id = j.org_id AND c.id = j.connection_id
			WHERE j.org_id = $1 AND j.id = $2 AND j.started_at IS NOT NULL AND j.ended_at IS NULL AND sh.revoked_at IS NULL
			  AND c.status = 'active' AND c.gateway = $3 AND c.gateway_instance = $4`
	default:
		return v, ErrNotFound
	}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var guest *uuid.UUID
		var served string
		err := tx.QueryRow(ctx, q, org, id, holder.Gateway, holder.Instance).Scan(&v.Connection, &v.ExpiresAt, &guest, &served)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if served != holder.Gateway {
			return ErrNotFound // started by a gateway of another identity
		}
		if guest != nil {
			v.Guest = *guest
		}
		return nil
	})
	return v, err
}
