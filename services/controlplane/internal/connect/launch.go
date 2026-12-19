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
)

// Launch codes of the BastionOS client (ADR-0130). The console asks for a
// code to open an account in a program of the user's computer; the code
// travels in a bastionos:// link to the client, which redeems it once with
// the bastion it was configured for. The redemption issues the native
// ticket or the database token, for the session that asked for the code:
// a link that reaches the client holds no secret that opens anything by
// itself after a minute, and never the account's.

// LaunchCodeTTL is how long a launch code may wait to be redeemed.
const LaunchCodeTTL = 60 * time.Second

// LaunchCodePrefix starts every launch code, so that the client and the
// logs recognize one.
const LaunchCodePrefix = "blc_"

// Kinds of launch: what the client opens.
const (
	// LaunchSSH is a shell in the user's terminal (PuTTY, OpenSSH): a
	// native SSH ticket.
	LaunchSSH = "ssh"
	// LaunchSFTP is a file client (WinSCP, FileZilla): a native SSH ticket
	// of mode sftp.
	LaunchSFTP = "sftp"
	// LaunchRDP and LaunchVNC are a remote desktop in the user's RDP client
	// (ADR-0109).
	LaunchRDP = "rdp"
	LaunchVNC = "vnc"
	// LaunchDatabase is a database client (DBeaver, psql…): a database
	// token of the shortest validity.
	LaunchDatabase = "database"
)

// launchDatabaseProtocols are the protocols a database launch opens: those
// whose clients take a host, a port, a user name and a password. Oracle
// needs a service name and Kubernetes a kubeconfig: the console's own
// buttons remain for them.
var launchDatabaseProtocols = []string{ProtocolPostgreSQL, ProtocolMySQL, ProtocolSQLServer, ProtocolMongoDB, ProtocolRedis}

// IsLaunchKind reports whether kind is a kind of launch.
func IsLaunchKind(kind string) bool {
	return slices.Contains([]string{LaunchSSH, LaunchSFTP, LaunchRDP, LaunchVNC, LaunchDatabase}, kind)
}

// ErrLaunchCodeInvalid means the code is unknown, used or expired.
var ErrLaunchCodeInvalid = errors.New("invalid launch code")

// ErrNotLaunchable means the asset offers no protocol for the kind of
// launch asked for.
var ErrNotLaunchable = errors.New("the asset offers no protocol for this launch")

// LaunchCode is a code handed to the console.
type LaunchCode struct {
	// Code is LaunchCodePrefix, then the organization ID and 32 random
	// bytes, base64url. Only the hash of the random part is stored.
	Code      string
	Kind      string
	Protocol  string
	AssetName string
	Username  string
	ExpiresAt time.Time
}

// LaunchClaim is what a redeemed code stands for.
type LaunchClaim struct {
	Org       uuid.UUID
	Session   uuid.UUID
	User      uuid.UUID
	Account   uuid.UUID
	AssetName string
	Username  string
	Kind      string
	Client    netip.Addr
	// Confirmed: a reviewer confirmed the code (ADR-0138); issue for it
	// under WithConfirmed.
	Confirmed bool
}

// launchProtocol is the protocol of the account's asset that kind opens,
// read in tx; pgx.ErrNoRows when the asset has none.
func launchProtocol(ctx context.Context, tx pgx.Tx, org, account uuid.UUID, kind string) (string, error) {
	var want []string
	switch kind {
	case LaunchSSH, LaunchSFTP:
		want = []string{"ssh"}
	case LaunchRDP, LaunchVNC:
		want = []string{kind}
	default:
		want = launchDatabaseProtocols
	}
	var p string
	err := tx.QueryRow(ctx, `SELECT protocol FROM asset_protocols p JOIN accounts ac ON ac.org_id = p.org_id AND ac.asset_id = p.asset_id
		WHERE ac.org_id = $1 AND ac.id = $2 AND p.protocol = ANY($3) ORDER BY array_position($3, p.protocol) LIMIT 1`,
		org, account, want).Scan(&p)
	return p, err
}

// CreateLaunchCode gives user, in session, a code to open account@asset of
// org in a program of the user's computer. The access is decided now so
// that the console says at once that it is refused; it is decided again
// when the client redeems the code, and when the gateway redeems what the
// code turned into.
func (s *Service) CreateLaunchCode(ctx context.Context, user iam.User, session, org uuid.UUID, account, asset, kind string, client netip.Addr) (LaunchCode, error) {
	if !IsLaunchKind(kind) {
		return LaunchCode{}, fmt.Errorf("launch kind %q", kind)
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return LaunchCode{}, err
	}
	l := LaunchCode{Kind: kind}
	var accountID uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT ac.id, a.name, ac.username FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND lower(a.name) = lower($2) AND ac.username = $3`, org, asset, account).
			Scan(&accountID, &l.AssetName, &l.Username); err != nil {
			return err
		}
		var err error
		l.Protocol, err = launchProtocol(ctx, tx, org, accountID, kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotLaunchable
		}
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return LaunchCode{}, ErrTargetNotFound
	case err != nil:
		return LaunchCode{}, err
	}
	now := s.now()
	d, err := s.access.Decide(ctx, org, access.Request{User: user.ID, Account: accountID, Protocol: l.Protocol, SourceIP: client, At: now})
	if errors.Is(err, iam.ErrNotFound) {
		return LaunchCode{}, ErrTargetNotFound
	} else if err != nil {
		return LaunchCode{}, err
	}
	if !d.Allowed {
		return LaunchCode{}, &DeniedError{Reason: d.Reason}
	}
	mode := kind
	if kind == LaunchDatabase {
		mode = ModeSSH // a database client needs connect, as a shell
	}
	if !modeAllowed(mode, d.Actions) {
		return LaunchCode{}, &DeniedError{Reason: "action_not_allowed"}
	}
	if err := s.assetFrozen(ctx, org, user.ID, accountID); err != nil {
		return LaunchCode{}, err
	}
	confirmed := d.Confirm != nil
	if confirmed {
		if err := s.confirmed(ctx, user, session, org, accountID, l.Protocol, client, d, true); err != nil {
			return LaunchCode{}, err
		}
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return LaunchCode{}, err
	}
	digest := sha256.Sum256(secret)
	l.ExpiresAt = now.Add(LaunchCodeTTL)
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// Old codes of the organization are of no use any more.
		if _, err := tx.Exec(ctx, "DELETE FROM launch_codes WHERE org_id = $1 AND expires_at < $2", org, now.Add(-time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO launch_codes (token_hash, org_id, session_id, user_id, account_id, kind, client_address,
				created_at, expires_at, confirmed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			digest[:], org, session, user.ID, accountID, kind, addr(client), now, l.ExpiresAt, confirmed)
		return err
	})
	if err != nil {
		return LaunchCode{}, err
	}
	l.Code = LaunchCodePrefix + base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return l, nil
}

// RedeemLaunchCode uses a launch code, once, before it expires.
func (s *Service) RedeemLaunchCode(ctx context.Context, code string) (LaunchClaim, error) {
	if len(code) <= len(LaunchCodePrefix) || code[:len(LaunchCodePrefix)] != LaunchCodePrefix {
		return LaunchClaim{}, ErrLaunchCodeInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(code[len(LaunchCodePrefix):])
	if err != nil || len(raw) != 16+32 {
		return LaunchClaim{}, ErrLaunchCodeInvalid
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return LaunchClaim{}, ErrLaunchCodeInvalid
	}
	digest := sha256.Sum256(raw[16:])
	c := LaunchClaim{Org: org}
	var client string
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `UPDATE launch_codes SET used_at = $3
			WHERE org_id = $1 AND token_hash = $2 AND used_at IS NULL AND expires_at > $3
			RETURNING session_id, user_id, account_id, kind, client_address, confirmed`, org, digest[:], s.now()).
			Scan(&c.Session, &c.User, &c.Account, &c.Kind, &client, &c.Confirmed); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT a.name, ac.username FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, c.Account).Scan(&c.AssetName, &c.Username)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return LaunchClaim{}, ErrLaunchCodeInvalid
	} else if err != nil {
		return LaunchClaim{}, err
	}
	c.Client, _ = netip.ParseAddr(client)
	return c, nil
}
