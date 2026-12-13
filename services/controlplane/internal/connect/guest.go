// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Guest links (ADR-0123). The user of an open SSH or Telnet connection
// invites someone without an account through a link. The first browser
// that opens it claims it; the user admits the guest, who then joins
// through a ticket as a member invitee would. The guest types only when
// the user grants control and the organization allows guests to have it.

// Audit events of guest links; the others are those of sharing.
const (
	ShareGuestInvited  = "bastionos.audit.session.share.guest_invited/v1"
	ShareGuestOpened   = "bastionos.audit.session.share.guest_opened/v1"
	ShareGuestRefused  = "bastionos.audit.session.share.guest_refused/v1"
	ShareGuestAdmitted = "bastionos.audit.session.share.guest_admitted/v1"
)

// An organization's choice about guest links (organizations.guest_shares).
const (
	GuestOff     = "off"
	GuestObserve = "observe"
	GuestControl = "control"
)

// Bounds of a guest invitation.
const (
	DefaultGuestTTL = 30 * time.Minute
	MinGuestTTL     = 5 * time.Minute
	MaxGuestTTL     = 2 * time.Hour
	MaxGuestName    = 64
	// MaxGuests is the most guest invitations in force on a connection.
	MaxGuests = 5
)

// Where a guest stands, as their page shows it.
const (
	GuestWaiting  = "waiting"
	GuestAdmitted = "admitted"
	GuestEnded    = "ended"
)

// ShareEndGuestsOff is the reason a guest's page gives when the organization
// turned guest links off, besides those of sharing (ShareEndRevoked,
// ShareEndExpired, ShareEndConnection).
const ShareEndGuestsOff = "guests_off"

// Errors of guest links.
var (
	// ErrGuestLinksOff is a guest link in an organization that refuses them.
	ErrGuestLinksOff = errors.New("guest links are off in this organization")
	// ErrGuestControlOff is control for a guest where the organization
	// only lets guests watch.
	ErrGuestControlOff = errors.New("guests may only watch in this organization")
	// ErrGuestLinkUsed is a link opened in a second browser.
	ErrGuestLinkUsed = errors.New("this link was already opened elsewhere")
	// ErrGuestTooMany is a sixth guest invitation in force on a connection.
	ErrGuestTooMany = errors.New("too many guest invitations")
	// ErrGuestNotOpened is admitting a guest whose link nobody opened yet.
	ErrGuestNotOpened = errors.New("the link was not opened yet")
	// ErrGuestNotAdmitted is a guest asking to join before being admitted.
	ErrGuestNotAdmitted = errors.New("the guest was not admitted yet")
)

// GuestActor is the audit actor of a guest: the invitation stands for them.
func GuestActor(share uuid.UUID, name string) audit.Actor {
	return audit.Actor{Type: audit.ActorGuest, ID: share.String(), Display: name}
}

// GuestView is what a guest's page shows.
type GuestView struct {
	Share Share
	// Status is GuestWaiting, GuestAdmitted or GuestEnded; Reason says
	// why it ended.
	Status string
	Reason string
	// Mode is what the guest may do now: control only when the user
	// granted it and the organization allows it.
	Mode string
	// Watermark: the organization draws a watermark over sessions.
	Watermark bool
}

// guestPolicyTx reads org's choice about guest links.
func guestPolicyTx(ctx context.Context, tx pgx.Tx, org uuid.UUID) (string, error) {
	var p string
	err := tx.QueryRow(ctx, "SELECT guest_shares FROM organizations WHERE id = $1", org).Scan(&p)
	return p, err
}

// GuestPolicy returns org's choice about guest links.
func (s *Service) GuestPolicy(ctx context.Context, org uuid.UUID) (string, error) {
	var p string
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) (err error) {
		p, err = guestPolicyTx(ctx, tx, org)
		return err
	})
	return p, err
}

// GuestName cleans a guest's name: trimmed, 1 to MaxGuestName characters,
// no control characters. ok is false otherwise.
func GuestName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxGuestName {
		return "", false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return "", false
		}
	}
	return name, true
}

// CreateGuestShare invites a guest named name to connection id, on
// behalf of owner, the connection's user, for ttl (DefaultGuestTTL when
// zero), at most until the connection expires. It returns the invitation
// and the link's token, which is never stored and never returned again.
func (s *Service) CreateGuestShare(ctx context.Context, org, id uuid.UUID, owner iam.User, session uuid.UUID, name, mode string,
	ttl time.Duration) (Share, string, error) {
	if ttl == 0 {
		ttl = DefaultGuestTTL
	}
	name, ok := GuestName(name)
	if !ok || (mode != ShareObserve && mode != ShareControl) || ttl < MinGuestTTL || ttl > MaxGuestTTL {
		return Share{}, "", ErrShareInvalid
	}
	secret, digest, err := ticketSecret()
	if err != nil {
		return Share{}, "", err
	}
	now := s.now()
	shID := uuid.Must(uuid.NewV7())
	var sh Share
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		policy, err := guestPolicyTx(ctx, tx, org)
		if err != nil {
			return err
		}
		switch {
		case policy == GuestOff:
			return ErrGuestLinksOff
		case mode == ShareControl && policy != GuestControl:
			return ErrGuestControlOff
		}
		var c conn
		var status string
		err = tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at FROM connections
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
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM connection_shares WHERE org_id = $1 AND connection_id = $2
			AND user_id IS NULL AND revoked_at IS NULL AND expires_at > $3`, org, id, now).Scan(&n); err != nil {
			return err
		}
		if n >= MaxGuests {
			return ErrGuestTooMany
		}
		if _, err := tx.Exec(ctx, `INSERT INTO connection_shares (id, org_id, connection_id, owner_id, user_id, mode, created_at, expires_at,
				guest_name, guest_token_hash) VALUES ($1, $2, $3, $4, NULL, $5, $6, $7, $8, $9)`,
			shID, org, id, owner.ID, mode, now, expires, name, digest); err != nil {
			return err
		}
		if sh, err = scanShare(tx.QueryRow(ctx, "SELECT "+shareColumns+shareFrom+" WHERE sh.org_id = $1 AND sh.id = $2", org, shID)); err != nil {
			return err
		}
		ev := s.sessionEvent(ctx, tx, ShareGuestInvited, org, id, c, audit.Success, shareData(sh))
		ev.SessionID = session.String()
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return Share{}, "", err
	}
	return sh, base64.RawURLEncoding.EncodeToString(append(org[:], secret...)), nil
}

// parseGuestToken splits a link's token into its organization and the
// hash of its secret.
func parseGuestToken(token string) (uuid.UUID, []byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 16+32 {
		return uuid.Nil, nil, false
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return uuid.Nil, nil, false
	}
	digest := sha256.Sum256(raw[16:])
	return org, digest[:], true
}

// guestRow is a guest invitation read by its link, for update.
type guestRow struct {
	sh        Share
	c         conn
	claim     []byte
	policy    string
	watermark bool
}

func lockGuest(ctx context.Context, tx pgx.Tx, org uuid.UUID, digest []byte) (guestRow, error) {
	var g guestRow
	var err error
	g.sh, err = scanShare(tx.QueryRow(ctx, "SELECT "+shareColumns+shareFrom+` WHERE sh.org_id = $1 AND sh.guest_token_hash = $2
		AND sh.user_id IS NULL FOR UPDATE OF sh`, org, digest))
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrShareNotFound
	} else if err != nil {
		return g, err
	}
	if err := tx.QueryRow(ctx, "SELECT guest_claim_hash FROM connection_shares WHERE org_id = $1 AND id = $2", org, g.sh.ID).
		Scan(&g.claim); err != nil {
		return g, err
	}
	if err := tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at FROM connections
		WHERE org_id = $1 AND id = $2`, org, g.sh.Connection).Scan(&g.c.user, &g.c.asset, &g.c.account, &g.c.protocol, &g.c.status,
		&g.c.expiresAt); err != nil {
		return g, err
	}
	err = tx.QueryRow(ctx, "SELECT guest_shares, session_watermark FROM organizations WHERE id = $1", org).Scan(&g.policy, &g.watermark)
	return g, err
}

// view is what the guest's page shows of g at now.
func (g guestRow) view(now time.Time) GuestView {
	v := GuestView{Share: g.sh, Status: GuestWaiting, Mode: ShareObserve, Watermark: g.watermark}
	switch {
	case g.c.status != StatusActive:
		v.Status, v.Reason = GuestEnded, ShareEndConnection
	case g.sh.RevokedAt != nil:
		v.Status, v.Reason = GuestEnded, ShareEndRevoked
	case !now.Before(g.sh.ExpiresAt):
		v.Status, v.Reason = GuestEnded, ShareEndExpired
	case g.policy == GuestOff:
		v.Status, v.Reason = GuestEnded, ShareEndGuestsOff
	case g.sh.GuestAdmittedAt != nil:
		v.Status = GuestAdmitted
	}
	if g.sh.Mode == ShareControl && g.policy == GuestControl {
		v.Mode = ShareControl
	}
	return v
}

// claimMatches reports whether claim is the one stored as stored.
func claimMatches(stored []byte, claim string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(claim)
	if err != nil || len(raw) != 32 || len(stored) != 32 {
		return false
	}
	d := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare(d[:], stored) == 1
}

// ClaimGuest opens a guest link from client. The first browser claims it
// and gets a claim (returned once); the same browser presents its claim
// again to come back. Any other is refused with ErrGuestLinkUsed, and the
// refusal is audited. An unknown link, or one no longer in force, is
// ErrShareNotFound.
func (s *Service) ClaimGuest(ctx context.Context, token, claim string, client netip.Addr) (GuestView, string, error) {
	org, digest, ok := parseGuestToken(token)
	if !ok {
		return GuestView{}, "", ErrShareNotFound
	}
	var v GuestView
	var fresh string
	var refused bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		g, err := lockGuest(ctx, tx, org, digest)
		if err != nil {
			return err
		}
		now := s.now()
		if g.claim != nil {
			if claimMatches(g.claim, claim) {
				v = g.view(now)
				return nil
			}
			if v = g.view(now); v.Status == GuestEnded {
				return ErrShareNotFound
			}
			refused = true
			data := shareData(g.sh)
			data["client_address"] = addr(client)
			ev := s.sessionEvent(ctx, tx, ShareGuestRefused, org, g.sh.Connection, g.c, audit.Failure, data)
			actor := GuestActor(g.sh.ID, g.sh.Username)
			ev.Actor = &actor
			return audit.Append(ctx, tx, ev)
		}
		if v = g.view(now); v.Status == GuestEnded {
			return ErrShareNotFound
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		h := sha256.Sum256(raw)
		if _, err := tx.Exec(ctx, `UPDATE connection_shares SET guest_claim_hash = $3, guest_claimed_at = $4, guest_claim_address = $5
			WHERE org_id = $1 AND id = $2`, org, g.sh.ID, h[:], now, addr(client)); err != nil {
			return err
		}
		fresh = base64.RawURLEncoding.EncodeToString(raw)
		g.sh.GuestOpenedAt, g.sh.GuestAddress = &now, addr(client)
		v = g.view(now)
		data := shareData(g.sh)
		data["client_address"] = addr(client)
		ev := s.sessionEvent(ctx, tx, ShareGuestOpened, org, g.sh.Connection, g.c, audit.Success, data)
		actor := GuestActor(g.sh.ID, g.sh.Username)
		ev.Actor = &actor
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return GuestView{}, "", err
	}
	if refused {
		return GuestView{}, "", ErrGuestLinkUsed
	}
	return v, fresh, nil
}

// guest reads the invitation of a link for the browser that claimed it.
func (s *Service) guest(ctx context.Context, tx pgx.Tx, org uuid.UUID, digest []byte, claim string) (guestRow, error) {
	g, err := lockGuest(ctx, tx, org, digest)
	if err != nil {
		return g, err
	}
	if g.claim == nil || !claimMatches(g.claim, claim) {
		return g, ErrShareNotFound
	}
	return g, nil
}

// GuestState is where the guest of a link stands, for the browser that
// claimed it.
func (s *Service) GuestState(ctx context.Context, token, claim string) (GuestView, error) {
	org, digest, ok := parseGuestToken(token)
	if !ok {
		return GuestView{}, ErrShareNotFound
	}
	var v GuestView
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		g, err := s.guest(ctx, tx, org, digest, claim)
		if err != nil {
			return err
		}
		v = g.view(s.now())
		return nil
	})
	return v, err
}

// CreateGuestTicket gives the admitted guest of a link, in the browser
// that claimed it, a ticket to join the connection.
func (s *Service) CreateGuestTicket(ctx context.Context, token, claim string, client netip.Addr) (ShareTicket, error) {
	org, digest, ok := parseGuestToken(token)
	if !ok {
		return ShareTicket{}, ErrShareNotFound
	}
	secret, tdigest, err := ticketSecret()
	if err != nil {
		return ShareTicket{}, err
	}
	now := s.now()
	t := ShareTicket{ID: uuid.Must(uuid.NewV7()), ExpiresAt: now.Add(ShareTicketTTL)}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		g, err := s.guest(ctx, tx, org, digest, claim)
		if err != nil {
			return err
		}
		switch g.view(now).Status {
		case GuestEnded:
			return ErrShareEnded
		case GuestWaiting:
			return ErrGuestNotAdmitted
		}
		_, err = tx.Exec(ctx, `INSERT INTO connection_share_joins (id, org_id, share_id, connection_id, user_id, session_id, token_hash,
				client_address, created_at, expires_at) VALUES ($1, $2, $3, $4, NULL, NULL, $5, $6, $7, $8)`,
			t.ID, org, g.sh.ID, g.sh.Connection, tdigest, addr(client), now, t.ExpiresAt)
		return err
	})
	if err != nil {
		return ShareTicket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return t, nil
}

// AdmitGuest lets the guest of invitation id in, once their link was
// opened. Only the connection's user may. Admitting again changes nothing.
func (s *Service) AdmitGuest(ctx context.Context, org, id uuid.UUID, by iam.User, session uuid.UUID) (Share, error) {
	var sh Share
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var c conn
		var err error
		if sh, c, err = lockShare(ctx, tx, org, id); err != nil {
			return err
		}
		if sh.Owner != by.ID || !sh.Guest {
			return ErrShareNotFound
		}
		now := s.now()
		if !sh.InForce(now) || c.status != StatusActive {
			return ErrShareEnded
		}
		if sh.GuestOpenedAt == nil {
			return ErrGuestNotOpened
		}
		if sh.GuestAdmittedAt != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE connection_shares SET guest_admitted_at = $3 WHERE org_id = $1 AND id = $2", org, id, now); err != nil {
			return err
		}
		sh.GuestAdmittedAt = &now
		data := shareData(sh)
		data["client_address"] = sh.GuestAddress
		ev := s.sessionEvent(ctx, tx, ShareGuestAdmitted, org, sh.Connection, c, audit.Success, data)
		ev.SessionID = session.String()
		return audit.Append(ctx, tx, ev)
	})
	return sh, err
}
