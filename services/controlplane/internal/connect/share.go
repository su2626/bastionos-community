// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Session sharing (ADR-0037). The user of an open SSH connection invites
// another member of the organization to see it; the invitee observes, and
// types only once the owner grants control and while their own access
// policies allow them to connect to that account. An invitee joins
// through a ticket the gateway that holds the connection redeems once.
// Invitations, joins, control handovers and revocations are audited.

// Audit events of session sharing.
const (
	ShareInvited          = "bastionos.audit.session.share.invited/v1"
	ShareJoined           = "bastionos.audit.session.share.joined/v1"
	ShareLeft             = "bastionos.audit.session.share.left/v1"
	ShareControlGranted   = "bastionos.audit.session.share.control_granted/v1"
	ShareControlWithdrawn = "bastionos.audit.session.share.control_withdrawn/v1"
	ShareRevoked          = "bastionos.audit.session.share.revoked/v1"
)

// Modes of an invitation.
const (
	ShareObserve = "observe"
	ShareControl = "control"
)

// Validity of an invitation.
const (
	DefaultShareTTL = time.Hour
	MaxShareTTL     = 8 * time.Hour
	ShareTicketTTL  = TicketTTL
)

// Reasons a join stops at a heartbeat.
const (
	ShareEndRevoked    = "share_revoked"
	ShareEndExpired    = "share_expired"
	ShareEndConnection = "connection_ended"
	ShareEndAccess     = "access_revoked"
)

// Errors of session sharing.
var (
	// ErrShareInvalid is a mode, validity or invitee out of bounds.
	ErrShareInvalid = errors.New("invalid invitation")
	// ErrShareExists is a second invitation in force for the same invitee.
	ErrShareExists = errors.New("an invitation is already in force")
	// ErrShareNotFound is an unknown invitation, or one the caller may not
	// see or act on.
	ErrShareNotFound = errors.New("invitation not found")
	// ErrShareEnded is an invitation revoked or expired, or whose
	// connection ended.
	ErrShareEnded = errors.New("invitation no longer in force")
	// ErrNotOwner is a change by someone other than the connection's user.
	ErrNotOwner = errors.New("only the user of the connection may do this")
)

// Share is an invitation to an open connection.
type Share struct {
	ID         uuid.UUID
	Org        uuid.UUID
	Connection uuid.UUID
	Owner      uuid.UUID
	OwnerName  string
	User       uuid.UUID
	Username   string
	Mode       string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	// AssetName and AccountName name the connection's target.
	AssetName   string
	AccountName string
	// Joined is when the invitee's current join started, nil when they
	// are not watching.
	Joined *time.Time
	// Guest is an invitation by link to someone without an account
	// (ADR-0123): User is uuid.Nil and Username is the guest's name.
	Guest bool
	// GuestOpenedAt and GuestAddress are when and from where the link
	// was opened, GuestAdmittedAt when the user let the guest in.
	GuestOpenedAt   *time.Time
	GuestAddress    string
	GuestAdmittedAt *time.Time
}

// InForce reports whether the invitation can still be used at now.
func (sh Share) InForce(now time.Time) bool { return sh.RevokedAt == nil && now.Before(sh.ExpiresAt) }

// ShareTicket is what the invitee's console presents to the gateway.
type ShareTicket struct {
	ID        uuid.UUID
	Token     string
	ExpiresAt time.Time
}

// ShareJoin is an invitee's redeemed join.
type ShareJoin struct {
	ID         uuid.UUID
	Org        uuid.UUID
	Share      uuid.UUID
	Connection uuid.UUID
	User       uuid.UUID
	Session    uuid.UUID
	Owner      uuid.UUID
	Account    uuid.UUID
	Mode       string
	ExpiresAt  time.Time // the invitation's or the connection's, the earliest
	// Ended, when not empty, is why the join must stop: ShareEndRevoked,
	// ShareEndExpired or ShareEndConnection.
	Ended string
	// Relay is the peer URL of the replica that holds the connection when
	// another replica redeemed the ticket (ADR-0038).
	Relay string
	// Guest is a join through a guest link (ADR-0123): User and Session
	// are uuid.Nil, GuestName names the guest.
	Guest     bool
	GuestName string
}

const shareColumns = `sh.id, sh.org_id, sh.connection_id, sh.owner_id, coalesce(ou.username, ''), sh.user_id,
	coalesce(iu.username, sh.guest_name, ''),
	sh.mode, sh.created_at, sh.expires_at, sh.revoked_at, a.name, ac.username,
	(SELECT max(j.started_at) FROM connection_share_joins j WHERE j.org_id = sh.org_id AND j.share_id = sh.id
	   AND j.started_at IS NOT NULL AND j.ended_at IS NULL),
	sh.guest_name IS NOT NULL, sh.guest_claimed_at, sh.guest_claim_address, sh.guest_admitted_at`

const shareFrom = ` FROM connection_shares sh
	JOIN connections c ON c.org_id = sh.org_id AND c.id = sh.connection_id
	JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id
	JOIN history_accounts ac ON ac.org_id = c.org_id AND ac.id = c.account_id
	LEFT JOIN users ou ON ou.id = sh.owner_id
	LEFT JOIN users iu ON iu.id = sh.user_id`

func scanShare(row pgx.Row) (Share, error) {
	var sh Share
	var user uuid.NullUUID
	err := row.Scan(&sh.ID, &sh.Org, &sh.Connection, &sh.Owner, &sh.OwnerName, &user, &sh.Username, &sh.Mode,
		&sh.CreatedAt, &sh.ExpiresAt, &sh.RevokedAt, &sh.AssetName, &sh.AccountName, &sh.Joined,
		&sh.Guest, &sh.GuestOpenedAt, &sh.GuestAddress, &sh.GuestAdmittedAt)
	sh.User = user.UUID
	return sh, err
}

// CreateShare invites the active member of org named username to
// connection id, on behalf of owner, the connection's user, for ttl
// (DefaultShareTTL when zero), at most until the connection expires. The
// connection must be an open SSH connection. The invitee is named
// exactly: users are not shown the organization's members.
func (s *Service) CreateShare(ctx context.Context, org, id uuid.UUID, owner iam.User, session uuid.UUID, username, mode string,
	ttl time.Duration) (Share, error) {
	if ttl == 0 {
		ttl = DefaultShareTTL
	}
	if (mode != ShareObserve && mode != ShareControl) || ttl < time.Minute || ttl > MaxShareTTL || username == "" || len(username) > 128 {
		return Share{}, ErrShareInvalid
	}
	var user uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT u.id FROM org_members m JOIN users u ON u.id = m.user_id
			WHERE m.org_id = $1 AND u.username = lower($2) AND u.status = 'active'`, org, username).Scan(&user)
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && user == owner.ID) {
		return Share{}, ErrShareInvalid
	} else if err != nil {
		return Share{}, err
	}
	now := s.now()
	shID := uuid.Must(uuid.NewV7())
	var sh Share
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var c conn
		var status string
		err := tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at FROM connections
			WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).Scan(&c.user, &c.asset, &c.account, &c.protocol, &status, &c.expiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if c.user != owner.ID {
			return ErrNotOwner
		}
		if status != StatusActive || !isShell(c.protocol) {
			return ErrState
		}
		expires := earliest(now.Add(ttl), c.expiresAt)
		if !expires.After(now) {
			return ErrState
		}
		// An expired invitation makes room for a new one.
		if _, err := tx.Exec(ctx, `UPDATE connection_shares SET revoked_at = $5, revoked_by = owner_id
			WHERE org_id = $1 AND connection_id = $2 AND user_id = $3 AND owner_id = $4 AND revoked_at IS NULL AND expires_at <= $5`,
			org, id, user, owner.ID, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO connection_shares (id, org_id, connection_id, owner_id, user_id, mode, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, shID, org, id, owner.ID, user, mode, now, expires)
		if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrShareExists
		} else if err != nil {
			return err
		}
		if sh, err = scanShare(tx.QueryRow(ctx, "SELECT "+shareColumns+shareFrom+" WHERE sh.org_id = $1 AND sh.id = $2", org, shID)); err != nil {
			return err
		}
		ev := s.sessionEvent(ctx, tx, ShareInvited, org, id, c, audit.Success, shareData(sh))
		ev.SessionID = session.String()
		return audit.Append(ctx, tx, ev)
	})
	return sh, err
}

func shareData(sh Share) map[string]any {
	d := map[string]any{"share_id": sh.ID.String(), "participant_id": sh.User.String(), "participant": sh.Username,
		"mode": sh.Mode, "expires_at": sh.ExpiresAt.UTC().Format(time.RFC3339)}
	if sh.Guest {
		// A guest has no user: the invitation stands for them (ADR-0123).
		d["participant_id"] = sh.ID.String()
		d["guest_name"] = sh.Username
	}
	return d
}

// Shares returns the invitations to connection id, newest first: those of
// its user, or all of them for an administrator (admin).
func (s *Service) Shares(ctx context.Context, org, id, by uuid.UUID, admin bool) ([]Share, error) {
	var out []Share
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var owner uuid.UUID
		err := tx.QueryRow(ctx, "SELECT user_id FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != by && !admin) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+shareColumns+shareFrom+" WHERE sh.org_id = $1 AND sh.connection_id = $2 ORDER BY sh.created_at DESC LIMIT 100", org, id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Share, error) { return scanShare(r) })
		return err
	})
	return out, err
}

// MyShares returns the invitations in force to user in org, whose
// connection is still open, newest first.
func (s *Service) MyShares(ctx context.Context, org, user uuid.UUID) ([]Share, error) {
	var out []Share
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+shareColumns+shareFrom+` WHERE sh.org_id = $1 AND sh.user_id = $2
			AND sh.revoked_at IS NULL AND sh.expires_at > $3 AND c.status = 'active' ORDER BY sh.created_at DESC LIMIT 100`, org, user, s.now())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Share, error) { return scanShare(r) })
		return err
	})
	return out, err
}

// lockShare reads invitation id for update, with its connection.
func lockShare(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (Share, conn, error) {
	var c conn
	sh, err := scanShare(tx.QueryRow(ctx, "SELECT "+shareColumns+shareFrom+" WHERE sh.org_id = $1 AND sh.id = $2 FOR UPDATE OF sh", org, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Share{}, c, ErrShareNotFound
	} else if err != nil {
		return Share{}, c, err
	}
	err = tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at FROM connections
		WHERE org_id = $1 AND id = $2`, org, sh.Connection).Scan(&c.user, &c.asset, &c.account, &c.protocol, &c.status, &c.expiresAt)
	return sh, c, err
}

// SetShareMode grants control of the connection to the invitee, or takes
// it back (mode ShareObserve). Only the connection's user may.
func (s *Service) SetShareMode(ctx context.Context, org, id uuid.UUID, by iam.User, session uuid.UUID, mode string) (Share, error) {
	if mode != ShareObserve && mode != ShareControl {
		return Share{}, ErrShareInvalid
	}
	var sh Share
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var c conn
		var err error
		if sh, c, err = lockShare(ctx, tx, org, id); err != nil {
			return err
		}
		if sh.Owner != by.ID {
			return ErrShareNotFound
		}
		if !sh.InForce(s.now()) || c.status != StatusActive {
			return ErrShareEnded
		}
		if sh.Mode == mode {
			return nil
		}
		if sh.Guest && mode == ShareControl {
			if policy, err := guestPolicyTx(ctx, tx, org); err != nil {
				return err
			} else if policy != GuestControl {
				return ErrGuestControlOff
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE connection_shares SET mode = $3 WHERE org_id = $1 AND id = $2", org, id, mode); err != nil {
			return err
		}
		sh.Mode = mode
		schema := ShareControlGranted
		if mode == ShareObserve {
			schema = ShareControlWithdrawn
		}
		ev := s.sessionEvent(ctx, tx, schema, org, sh.Connection, c, audit.Success, shareData(sh))
		ev.SessionID = session.String()
		return audit.Append(ctx, tx, ev)
	})
	return sh, err
}

// RevokeShare revokes invitation id: by the connection's user, or by an
// administrator (admin). Joins in progress end at their next heartbeat.
// Revoking a revoked invitation changes nothing.
func (s *Service) RevokeShare(ctx context.Context, org, id uuid.UUID, by iam.User, session uuid.UUID, admin bool) (Share, error) {
	var sh Share
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var c conn
		var err error
		if sh, c, err = lockShare(ctx, tx, org, id); err != nil {
			return err
		}
		if sh.Owner != by.ID && !admin {
			return ErrShareNotFound
		}
		if sh.RevokedAt != nil {
			return nil
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE connection_shares SET revoked_at = $3, revoked_by = $4 WHERE org_id = $1 AND id = $2",
			org, id, now, by.ID); err != nil {
			return err
		}
		sh.RevokedAt = &now
		ev := s.sessionEvent(ctx, tx, ShareRevoked, org, sh.Connection, c, audit.Success, shareData(sh))
		if by.ID != sh.Owner {
			actor := audit.UserActor(by.ID, by.Username)
			ev.Actor = &actor
			ev.Data["user_id"] = c.user.String()
		}
		ev.SessionID = session.String()
		return audit.Append(ctx, tx, ev)
	})
	return sh, err
}

// CreateShareTicket gives user, the invitee of invitation id, in their
// console session, a ticket to join the connection.
func (s *Service) CreateShareTicket(ctx context.Context, org, id uuid.UUID, user iam.User, session uuid.UUID,
	client netip.Addr) (ShareTicket, error) {
	secret, digest, err := ticketSecret()
	if err != nil {
		return ShareTicket{}, err
	}
	now := s.now()
	t := ShareTicket{ID: uuid.Must(uuid.NewV7()), ExpiresAt: now.Add(ShareTicketTTL)}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		sh, c, err := lockShare(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if sh.Guest || sh.User != user.ID {
			return ErrShareNotFound
		}
		if !sh.InForce(now) || c.status != StatusActive {
			return ErrShareEnded
		}
		_, err = tx.Exec(ctx, `INSERT INTO connection_share_joins (id, org_id, share_id, connection_id, user_id, session_id, token_hash,
				client_address, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			t.ID, org, id, sh.Connection, user.ID, session, digest, addr(client), now, t.ExpiresAt)
		return err
	})
	if err != nil {
		return ShareTicket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return t, nil
}

// RedeemShare starts the join of a ticket for gateway, which must hold
// the connection, once. The caller checks the invitee's session and
// membership, and their access for control, before StartShareJoin.
func (s *Service) RedeemShare(ctx context.Context, token string, gw Caller) (ShareJoin, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 16+32 {
		return ShareJoin{}, ErrTicketInvalid
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return ShareJoin{}, ErrTicketInvalid
	}
	digest := sha256.Sum256(raw[16:])
	j := ShareJoin{Org: org}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var user, session uuid.NullUUID
		var guest *string
		var held, instance, peer, status string
		var revoked *time.Time
		var shareExpires, connExpires time.Time
		now := s.now()
		err := tx.QueryRow(ctx, `UPDATE connection_share_joins j SET started_at = $3, gateway = $4
			FROM connection_shares sh, connections c
			WHERE j.org_id = $1 AND j.token_hash = $2 AND j.started_at IS NULL AND j.expires_at > $3
			  AND sh.org_id = j.org_id AND sh.id = j.share_id AND c.org_id = j.org_id AND c.id = j.connection_id
			RETURNING j.id, j.share_id, j.connection_id, j.user_id, j.session_id, sh.owner_id, c.account_id, sh.mode,
			  sh.revoked_at, sh.expires_at, c.expires_at, coalesce(c.gateway, ''), coalesce(c.gateway_instance, ''),
			  coalesce(c.gateway_peer, ''), c.status, sh.guest_name`,
			org, digest[:], now, gw.Gateway).Scan(&j.ID, &j.Share, &j.Connection, &user, &session, &j.Owner, &j.Account, &j.Mode,
			&revoked, &shareExpires, &connExpires, &held, &instance, &peer, &status, &guest)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTicketInvalid
		} else if err != nil {
			return err
		}
		j.User, j.Session = user.UUID, session.UUID
		if guest != nil {
			j.Guest, j.GuestName = true, *guest
		}
		j.ExpiresAt = earliest(shareExpires, connExpires)
		if status != StatusActive {
			return ErrState
		}
		if revoked != nil || !now.Before(shareExpires) {
			return ErrShareEnded
		}
		if frozen, err := connFrozen(ctx, tx, org, j.Connection, j.User); err != nil || frozen {
			if err == nil {
				err = ErrState
			}
			return err
		}
		j.Relay, err = gw.holder(held, instance, peer)
		return err
	})
	if err != nil {
		return ShareJoin{}, err
	}
	return j, nil
}

// MayControl reports whether user's own access policies allow them to
// connect to account now, from client, by the protocol of connection (SSH
// or Telnet, ADR-0074): control of a shared connection is never more than
// the invitee could do on their own.
func (s *Service) MayControl(ctx context.Context, org, user, account, connection uuid.UUID, client netip.Addr) (bool, error) {
	var protocol string
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT protocol FROM connections WHERE org_id = $1 AND id = $2", org, connection).Scan(&protocol)
	}); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	d, err := s.access.Decide(ctx, org, access.Request{User: user, Account: account, Protocol: protocol, SourceIP: client, At: s.now()})
	if errors.Is(err, iam.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return d.Allowed && slices.Contains(d.Actions, access.ActionConnect), nil
}

// JoinClient is the address the invitee asked for the ticket from.
func (s *Service) JoinClient(ctx context.Context, j ShareJoin) (netip.Addr, error) {
	var a string
	err := s.db.InOrg(ctx, j.Org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT client_address FROM connection_share_joins WHERE org_id = $1 AND id = $2", j.Org, j.ID).Scan(&a)
	})
	if err != nil || a == "" {
		return netip.Addr{}, err
	}
	p, perr := netip.ParseAddr(a)
	if perr != nil {
		return netip.Addr{}, nil //nolint:nilerr // an address that does not parse is unknown
	}
	return p, nil
}

// GetShareJoin returns a started join held by gateway, with its
// invitation's current mode; Ended says why it must stop, if it must. An
// ended join is returned only when ended is true.
func (s *Service) GetShareJoin(ctx context.Context, org, id uuid.UUID, gateway string, ended bool) (ShareJoin, error) {
	j := ShareJoin{ID: id, Org: org}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var user, session uuid.NullUUID
		var guest *string
		var status string
		var revoked *time.Time
		var shareExpires, connExpires time.Time
		err := tx.QueryRow(ctx, `SELECT j.share_id, j.connection_id, j.user_id, j.session_id, sh.owner_id, c.account_id, sh.mode,
				sh.revoked_at, sh.expires_at, c.expires_at, c.status, sh.guest_name
			FROM connection_share_joins j
			JOIN connection_shares sh ON sh.org_id = j.org_id AND sh.id = j.share_id
			JOIN connections c ON c.org_id = j.org_id AND c.id = j.connection_id
			WHERE j.org_id = $1 AND j.id = $2 AND j.gateway = $3 AND j.started_at IS NOT NULL AND (j.ended_at IS NULL OR $4)`,
			org, id, gateway, ended).Scan(&j.Share, &j.Connection, &user, &session, &j.Owner, &j.Account, &j.Mode,
			&revoked, &shareExpires, &connExpires, &status, &guest)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMonitorNotFound
		} else if err != nil {
			return err
		}
		j.User, j.Session = user.UUID, session.UUID
		if guest != nil {
			j.Guest, j.GuestName = true, *guest
		}
		j.ExpiresAt = earliest(shareExpires, connExpires)
		switch {
		case status != StatusActive:
			j.Ended = ShareEndConnection
		case revoked != nil:
			j.Ended = ShareEndRevoked
		case !s.now().Before(shareExpires):
			j.Ended = ShareEndExpired
		}
		return nil
	})
	return j, err
}

// StartShareJoin audits the start of a join the caller allowed, in mode.
func (s *Service) StartShareJoin(ctx context.Context, j ShareJoin, by iam.User, mode string) error {
	return s.shareJoinEvent(ctx, j, by, ShareJoined, "", map[string]any{"mode": mode})
}

// CancelShareJoin ends a join that was redeemed but not allowed.
func (s *Service) CancelShareJoin(ctx context.Context, j ShareJoin, reason string) error {
	return s.db.InOrg(ctx, j.Org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE connection_share_joins SET ended_at = $3, end_reason = $4
			WHERE org_id = $1 AND id = $2 AND ended_at IS NULL`, j.Org, j.ID, s.now(), reason)
		return err
	})
}

// EndShareJoin records and audits the end of a join, once.
func (s *Service) EndShareJoin(ctx context.Context, j ShareJoin, by iam.User, reason string) error {
	if !validEndReason(reason) {
		reason = "ended"
	}
	return s.shareJoinEvent(ctx, j, by, ShareLeft, reason, nil)
}

func (s *Service) shareJoinEvent(ctx context.Context, j ShareJoin, by iam.User, schema, reason string, extra map[string]any) error {
	return s.db.InOrg(ctx, j.Org, func(tx pgx.Tx) error {
		var c conn
		err := tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, expires_at FROM connections WHERE org_id = $1 AND id = $2`,
			j.Org, j.Connection).Scan(&c.user, &c.asset, &c.account, &c.protocol, &c.expiresAt)
		if err != nil {
			return err
		}
		data := map[string]any{"share_id": j.Share.String(), "join_id": j.ID.String()}
		for k, v := range extra {
			data[k] = v
		}
		if reason != "" {
			tag, err := tx.Exec(ctx, `UPDATE connection_share_joins SET ended_at = $3, end_reason = $4
				WHERE org_id = $1 AND id = $2 AND ended_at IS NULL`, j.Org, j.ID, s.now(), reason)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil // already ended
			}
			data["end_reason"] = reason
		}
		ev := s.sessionEvent(ctx, tx, schema, j.Org, j.Connection, c, audit.Success, data)
		// The invitee acts; the owner, whose connection it is, is named.
		ev.Data["user_id"] = c.user.String()
		if ev.Actor != nil && ev.Actor.Display != "" {
			ev.Data["username"] = ev.Actor.Display
		}
		actor := audit.UserActor(by.ID, by.Username)
		if j.Guest {
			actor = GuestActor(j.Share, j.GuestName)
			ev.Data["guest_name"] = j.GuestName
		} else {
			ev.SessionID = j.Session.String()
		}
		ev.Actor = &actor
		return audit.Append(ctx, tx, ev)
	})
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// IsMember reports whether user still belongs to org.
func (s *Service) IsMember(ctx context.Context, user, org uuid.UUID) (bool, error) {
	err := s.member(ctx, user, org)
	if errors.Is(err, ErrTargetNotFound) {
		return false, nil
	}
	return err == nil, err
}
