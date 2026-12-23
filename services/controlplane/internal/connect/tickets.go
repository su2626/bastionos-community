// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// Terminal tickets (EP-SSH-02, ADR-0026). The web console asks for a
// ticket for an account; the browser presents it to the SSH gateway over
// a WebSocket; the gateway redeems it, once, and the control plane decides
// the connection then, for the session that asked for the ticket.

// TicketTTL is how long a ticket may wait to be redeemed.
const TicketTTL = 30 * time.Second

// NativeTicketTTL is how long the ticket of a native client may wait
// (ADR-0109, ADR-0130): the .rdp file is downloaded, opened, and the
// certificate of the gateway accepted first; a terminal or a file client
// is started and its host key checked.
const NativeTicketTTL = 5 * time.Minute

// ErrNotDesktop means a native client's ticket asked for another mode than
// a remote desktop, a shell or files.
var ErrNotDesktop = errors.New("native clients open remote desktops, shells and files only")

// IsNativeMode reports whether a native client's ticket may open mode: a
// remote desktop in an RDP client (ADR-0109), a shell or files in an SSH
// or SFTP client (ADR-0130).
func IsNativeMode(mode string) bool { return IsDesktop(mode) || mode == ModeSSH || mode == ModeSFTP }

// Terminal modes: what a ticket opens.
const (
	// ModeSSH is a shell; it needs the connect action.
	ModeSSH = "ssh"
	// ModeSFTP is a file browser; it needs download or upload.
	ModeSFTP = "sftp"
	// ModeRDP and ModeVNC are remote desktops through guacd (ADR-0067);
	// they need the connect action, and are decided for the protocol of
	// the same name.
	ModeRDP = "rdp"
	ModeVNC = "vnc"
	// ModeSQL is the SQL workbench (ADR-0073): the database gateway
	// redeems it as a client's connection to the account's SQL protocol
	// (PostgreSQL, MySQL/MariaDB, SQL Server or Oracle, ADR-0088); it
	// needs connect.
	ModeSQL = "sql"
	// ModeTelnet is a shell on a target reached by Telnet (ADR-0074); it
	// needs the connect action, and is decided for the protocol telnet.
	ModeTelnet = "telnet"
	// ModeWeb is a web interface of administration in an isolated browser
	// (ADR-0125), drawn as a desktop; it needs the connect action, and is
	// decided for the protocol web.
	ModeWeb = "web"
)

// sqlProtocols are the protocols the SQL workbench opens, in the order
// one is chosen when an asset offers several.
var sqlProtocols = []string{ProtocolPostgreSQL, ProtocolMySQL, ProtocolSQLServer, ProtocolOracle}

// IsSQLProtocol reports whether the SQL workbench opens protocol p.
func IsSQLProtocol(p string) bool { return slices.Contains(sqlProtocols, p) }

// IsDesktop reports whether mode is a remote desktop.
func IsDesktop(mode string) bool { return mode == ModeRDP || mode == ModeVNC }

// ticketProtocol is the protocol a ticket of mode is decided for.
func ticketProtocol(mode string) string {
	if IsDesktop(mode) || mode == ModeTelnet || mode == ModeWeb {
		return mode
	}
	return "ssh"
}

// isShell reports whether a connection of protocol is a terminal the
// gateway follows: SSH, or Telnet (ADR-0074).
func isShell(protocol string) bool { return protocol == "ssh" || protocol == ModeTelnet }

// TicketProtocol is the protocol a redeemed ticket of mode is decided for.
func TicketProtocol(mode string) string { return ticketProtocol(mode) }

// ErrTicketInvalid means the ticket is unknown, used or expired.
var ErrTicketInvalid = errors.New("invalid terminal ticket")

// ErrNotSQL means the asset offers no protocol the SQL workbench opens.
var ErrNotSQL = errors.New("the asset offers no SQL protocol")

// Ticket is a terminal ticket handed to the browser.
type Ticket struct {
	// Token is the ticket: the organization ID and 32 random bytes,
	// base64url. Only the hash of the random part is stored.
	Token     string
	Account   uuid.UUID
	AssetName string
	Username  string
	Mode      string
	// Protocol is the database protocol of a ModeSQL ticket.
	Protocol  string
	ExpiresAt time.Time
}

// TicketClaim is what a redeemed ticket stands for.
type TicketClaim struct {
	Session uuid.UUID
	User    uuid.UUID
	Org     uuid.UUID
	Account uuid.UUID
	Client  netip.Addr
	// Mode is what the ticket opens: ModeSSH, ModeSFTP or ModeExec.
	Mode string
	// Run and Command are the ad hoc run of a ModeExec ticket and the
	// command to run (ADR-0035).
	Run     uuid.UUID
	Command string
	// Rotation is the rotation a ModeRotate ticket opens (ADR-0070),
	// marked running by the redemption.
	Rotation uuid.UUID
	// Confirmed: a reviewer confirmed the connection the ticket opens
	// (ADR-0138).
	Confirmed bool
	// Internal and DecideFor: the rotation signs in as a service account
	// (ADR-0153); see Request.
	Internal  bool
	DecideFor uuid.UUID
}

// IssueTicket gives user, in session, a ticket for account@asset of org,
// to open mode (ModeSSH, ModeSFTP, ModeRDP, ModeVNC, ModeSQL, ModeTelnet or ModeWeb; "" is
// ModeSSH).
// The access decision is checked now so that the console can say at once
// that access is refused; it is made again, and audited, when the gateway
// redeems the ticket.
func (s *Service) IssueTicket(ctx context.Context, user iam.User, session, org uuid.UUID, account, asset, mode string, client netip.Addr) (Ticket, error) {
	return s.issueTicket(ctx, user, session, org, account, asset, mode, client, TicketTTL)
}

// IssueNativeTicket is IssueTicket for a native client: a remote desktop
// (ADR-0109), a shell or files (ADR-0130), valid NativeTicketTTL.
func (s *Service) IssueNativeTicket(ctx context.Context, user iam.User, session, org uuid.UUID, account, asset, mode string, client netip.Addr) (Ticket, error) {
	if !IsNativeMode(mode) {
		return Ticket{}, ErrNotDesktop
	}
	return s.issueTicket(ctx, user, session, org, account, asset, mode, client, NativeTicketTTL)
}

func (s *Service) issueTicket(ctx context.Context, user iam.User, session, org uuid.UUID, account, asset, mode string, client netip.Addr, ttl time.Duration) (Ticket, error) {
	if mode == "" {
		mode = ModeSSH
	}
	if mode != ModeSSH && mode != ModeSFTP && !IsDesktop(mode) && mode != ModeSQL && mode != ModeTelnet && mode != ModeWeb {
		return Ticket{}, fmt.Errorf("terminal mode %q", mode)
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return Ticket{}, err
	}
	var t Ticket
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT ac.id, a.name, ac.username FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND lower(a.name) = lower($2) AND ac.username = $3`, org, asset, account).
			Scan(&t.Account, &t.AssetName, &t.Username)
		if err != nil || mode != ModeSQL {
			return err
		}
		// The workbench speaks the account's SQL protocol.
		err = tx.QueryRow(ctx, `SELECT protocol FROM asset_protocols p JOIN accounts ac ON ac.org_id = p.org_id AND ac.asset_id = p.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2 AND p.protocol = ANY($3) ORDER BY array_position($3, p.protocol) LIMIT 1`,
			org, t.Account, sqlProtocols).Scan(&t.Protocol)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotSQL
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Ticket{}, ErrTargetNotFound
	} else if err != nil {
		return Ticket{}, err
	}
	now := s.now()
	protocol := ticketProtocol(mode)
	if mode == ModeSQL {
		protocol = t.Protocol
	}
	d, err := s.access.Decide(ctx, org, access.Request{User: user.ID, Account: t.Account, Protocol: protocol, SourceIP: client, At: now})
	if errors.Is(err, iam.ErrNotFound) {
		return Ticket{}, ErrTargetNotFound
	} else if err != nil {
		return Ticket{}, err
	}
	if !d.Allowed {
		return Ticket{}, &DeniedError{Reason: d.Reason}
	}
	if !modeAllowed(mode, d.Actions) {
		// A terminal is a shell: it needs connect; files need download or
		// upload.
		return Ticket{}, &DeniedError{Reason: "action_not_allowed"}
	}
	if err := s.assetFrozen(ctx, org, user.ID, t.Account); err != nil {
		return Ticket{}, err
	}
	confirmed := d.Confirm != nil
	if confirmed && !preconfirmed(ctx) {
		if err := s.confirmed(ctx, user, session, org, t.Account, protocol, client, d, canWait(ctx)); err != nil {
			return Ticket{}, err
		}
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return Ticket{}, err
	}
	digest := sha256.Sum256(secret)
	t.ExpiresAt = now.Add(ttl)
	t.Mode = mode
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// Old tickets of the organization are of no use any more.
		if _, err := tx.Exec(ctx, "DELETE FROM terminal_tickets WHERE org_id = $1 AND expires_at < $2", org, now.Add(-time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, client_address,
				mode, created_at, expires_at, confirmed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			digest[:], org, session, user.ID, t.Account, addr(client), mode, now, t.ExpiresAt, confirmed)
		return err
	})
	if err != nil {
		return Ticket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return t, nil
}

// RedeemTicket uses a ticket, once, before it expires.
func (s *Service) RedeemTicket(ctx context.Context, token string) (TicketClaim, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 16+32 {
		return TicketClaim{}, ErrTicketInvalid
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return TicketClaim{}, ErrTicketInvalid
	}
	digest := sha256.Sum256(raw[16:])
	c := TicketClaim{Org: org}
	var client string
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var run, rotation *uuid.UUID
		if err := tx.QueryRow(ctx, `UPDATE terminal_tickets SET used_at = $3
			WHERE org_id = $1 AND token_hash = $2 AND used_at IS NULL AND expires_at > $3
			RETURNING session_id, user_id, account_id, client_address, mode, adhoc_run_id, rotation_id, confirmed`, org, digest[:], s.now()).
			Scan(&c.Session, &c.User, &c.Account, &client, &c.Mode, &run, &rotation, &c.Confirmed); err != nil {
			return err
		}
		if rotation != nil {
			// The rotation runs once: a ticket redeemed after it ended (the
			// sweep failed it) opens nothing.
			c.Rotation = *rotation
			claimed, err := inventory.ClaimRotationTx(ctx, tx, org, c.Rotation, s.now())
			if err != nil {
				return err
			}
			if !claimed {
				return pgx.ErrNoRows
			}
			var rotated uuid.UUID
			if err := tx.QueryRow(ctx, "SELECT account_id FROM account_rotations WHERE org_id = $1 AND id = $2", org, c.Rotation).
				Scan(&rotated); err != nil {
				return err
			}
			c.Internal, c.DecideFor, err = internalRotation(ctx, tx, org, rotated, c.Account)
			return err
		}
		if run == nil {
			return nil
		}
		c.Run = *run
		// The first ticket redeemed for a target claims it: a second one,
		// asked for before the first was used, runs nothing.
		tag, err := tx.Exec(ctx, `UPDATE adhoc_run_targets SET claimed_at = $4
			WHERE org_id = $1 AND run_id = $2 AND account_id = $3 AND claimed_at IS NULL AND refused IS NULL`, org, c.Run, c.Account, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return tx.QueryRow(ctx, "SELECT command FROM adhoc_runs WHERE org_id = $1 AND id = $2", org, c.Run).Scan(&c.Command)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return TicketClaim{}, ErrTicketInvalid
	} else if err != nil {
		return TicketClaim{}, err
	}
	c.Client, _ = netip.ParseAddr(client)
	return c, nil
}

func modeAllowed(mode string, actions []string) bool {
	if mode == ModeSFTP {
		return slices.Contains(actions, access.ActionDownload) || slices.Contains(actions, access.ActionUpload)
	}
	// A shell (SSH or Telnet), an ad hoc command, a desktop and the SQL workbench need
	// connect.
	return slices.Contains(actions, access.ActionConnect)
}

// SetNow replaces the service's clock (tests).
func (s *Service) SetNow(now func() time.Time) { s.now = now }

// assetFrozen refuses a ticket or a token for an account whose asset is
// frozen by panic mode (ADR-0046), so the console says so at once. Other
// freezes are left to the connection, which refuses them without saying
// why: a frozen user is not warned that it was spotted.
func (s *Service) assetFrozen(ctx context.Context, org, user, account uuid.UUID) error {
	var reason string
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		reason, err = panicmode.FreezeReasonAccountTx(ctx, tx, org, user, account)
		return err
	}); err != nil {
		return err
	}
	if reason == panicmode.ReasonAssetFrozen {
		return &DeniedError{Reason: reason}
	}
	return nil
}
