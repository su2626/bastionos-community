// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Manual password rotation through a gateway (ADR-0070). The console asks
// for a rotation; the control plane writes the new password as a pending
// version (inventory.BeginRotation) and hands a ticket of mode rotate.
// The SSH gateway that redeems it gets a grant decided like any terminal
// (the administrator needs the connect action on the account), with the
// pending password wrapped beside the current one. It changes the
// password on the target, checks that the new one signs in, and reports
// the outcome on the connection.

// ModeRotate changes the password of the account on the target; it needs
// the connect action.
const ModeRotate = "rotate"

// Rotation outcomes a gateway reports.
const (
	RotationSucceeded = inventory.RotationSucceeded
	RotationFailed    = inventory.RotationFailed
	RotationUncertain = inventory.RotationUncertain
)

// Rotations keeps rotations (inventory.Store).
type Rotations interface {
	BeginRotation(ctx context.Context, v inventory.Vault, org, account, user uuid.UUID, o inventory.RotationOptions) (inventory.Rotation, error)
	CheckoutRotation(ctx context.Context, w inventory.SecretWrapper, org, id, connection uuid.UUID) (openbao.WrappedSecret, uuid.UUID, error)
	RotationOfConnection(ctx context.Context, org, connection uuid.UUID) (uuid.UUID, error)
	FinishRotation(ctx context.Context, v inventory.Vault, org, id uuid.UUID, from []string, outcome, reason string,
		actor *audit.Actor, resolvedBy *uuid.UUID) (inventory.Rotation, error)
	SweepRotations(ctx context.Context, v inventory.Vault, pendingFor, runningFor time.Duration) (int, error)
	QueuedRotations(ctx context.Context, limit int) ([]inventory.QueuedRotation, error)
	ClaimQueuedRotation(ctx context.Context, org, id uuid.UUID) (inventory.Rotation, bool, error)
	GetRotation(ctx context.Context, org, id uuid.UUID) (inventory.Rotation, error)
	RotationKind(ctx context.Context, org, id uuid.UUID) (inventory.RotationKind, error)
	RotationTarget(ctx context.Context, org, id uuid.UUID) (string, string, error)
}

// RotationRunningFor is how long a gateway may take to report a
// rotation before it is recorded as uncertain: its connection's lifetime
// is longer, but a rotation is bounded by the gateway to a few minutes.
const RotationRunningFor = 15 * time.Minute

// ErrRotationsUnavailable is returned when rotations cannot be made: no
// OpenBao.
var ErrRotationsUnavailable = errors.New("rotations unavailable")

// RotationTicket is a rotation that was begun and the ticket that opens it.
type RotationTicket struct {
	Rotation inventory.Rotation
	Ticket   Ticket
}

// BeginRotation rotates the password of account for user, in session: the
// access decision must allow user to connect to it now (made again, and
// audited, when the gateway redeems the ticket), the new password is
// written as pending, and a ticket of mode rotate opens it. o.Length is
// the new password's length (0: the default). With o.Via (account push,
// ADR-0086), the decision and the ticket are for that privileged
// account, the one the gateway signs in as.
func (s *Service) BeginRotation(ctx context.Context, user iam.User, session, org, account uuid.UUID, o inventory.RotationOptions,
	client netip.Addr) (RotationTicket, error) {
	if s.rotations == nil || s.Secrets == nil || s.Vault == nil {
		return RotationTicket{}, ErrRotationsUnavailable
	}
	if o.Length != 0 && (o.Length < inventory.MinPasswordLength || o.Length > inventory.MaxPasswordLength) {
		return RotationTicket{}, iam.ErrInvalid
	}
	o.Module, o.Reference = "", ""
	signIn := account
	if o.Via != uuid.Nil {
		signIn = o.Via
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return RotationTicket{}, err
	}
	var t Ticket
	var platform string
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ac.id, a.name, ac.username, a.platform FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, signIn).Scan(&t.Account, &t.AssetName, &t.Username, &platform)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RotationTicket{}, ErrTargetNotFound
	} else if err != nil {
		return RotationTicket{}, err
	}
	// A ticket opens an SSH gateway: a database account is rotated by a
	// module's schedule, which the database gateway claims (ADR-0139).
	if m := inventory.RotationMethod(platform); m != inventory.RotationPasswd && m != inventory.RotationWindows {
		return RotationTicket{}, inventory.ErrNotRotatable
	}
	now := s.now()
	d, err := s.rotationDecision(ctx, org, user.ID, account, signIn, "ssh", client, now)
	if errors.Is(err, iam.ErrNotFound) {
		return RotationTicket{}, ErrTargetNotFound
	} else if err != nil {
		return RotationTicket{}, err
	}
	if !d.Allowed {
		return RotationTicket{}, &DeniedError{Reason: d.Reason}
	}
	if !modeAllowed(ModeRotate, d.Actions) {
		return RotationTicket{}, &DeniedError{Reason: "action_not_allowed"}
	}
	r, err := s.rotations.BeginRotation(audit.WithActor(ctx, audit.UserActor(user.ID, user.Username)), s.Secrets, org, account, user.ID, o)
	if err != nil {
		return RotationTicket{}, err
	}
	secret, digest, err := ticketSecret()
	if err != nil {
		return RotationTicket{}, err
	}
	t.Mode, t.ExpiresAt = ModeRotate, now.Add(TicketTTL)
	// The pending rotation without a ticket ends, failed, when the sweep
	// finds it: nothing ran on the target.
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO terminal_tickets (token_hash, org_id, session_id, user_id, account_id, client_address,
				mode, rotation_id, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			digest, org, session, user.ID, signIn, addr(client), ModeRotate, r.ID, now, t.ExpiresAt)
		return err
	})
	if err != nil {
		return RotationTicket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	return RotationTicket{Rotation: r, Ticket: t}, nil
}

// rotationDecision is the access decision for user to rotate account by
// signing in as signIn (account itself, or the account a push goes
// through). On a service account (ADR-0153) no policy is asked for it: a
// push through it is decided for the account it changes, and its own
// rotation only on the state of the organization, the user, the asset and
// the account, by a member who may change secrets (checked by the caller).
func (s *Service) rotationDecision(ctx context.Context, org, user, account, signIn uuid.UUID, protocol string, client netip.Addr,
	at time.Time) (access.Decision, error) {
	d, err := s.access.Decide(ctx, org, access.Request{User: user, Account: signIn, Protocol: protocol, SourceIP: client, At: at, Internal: true})
	// On any other account, Internal changes nothing: the decision is the
	// policies'.
	if err != nil || d.Reason != access.ReasonInternal || signIn == account {
		return d, err
	}
	return s.access.Decide(ctx, org, access.Request{User: user, Account: account, Protocol: protocol, SourceIP: client, At: at})
}

// internalRotation reports, for a rotation of account signing in as
// signIn, whether the connection is BastionOS's own on a service account
// (ADR-0153), and the account its decision is made for then (uuid.Nil
// for the service account's own rotation).
func internalRotation(ctx context.Context, tx pgx.Tx, org, account, signIn uuid.UUID) (bool, uuid.UUID, error) {
	var service bool
	err := tx.QueryRow(ctx, "SELECT service_account FROM accounts WHERE org_id = $1 AND id = $2", org, signIn).Scan(&service)
	if err != nil || !service || signIn == account {
		return service, uuid.Nil, err
	}
	return true, account, nil
}

// OpenedRotation is what the gateway of a rotation gets: the new secret,
// wrapped, and for a push (ADR-0086) the account it is set for.
type OpenedRotation struct {
	NewSecret openbao.WrappedSecret
	Push      *Push
}

// Push is the account a pushed secret is set for: the grant's own account
// is the privileged one the gateway signs in as.
type Push struct {
	Account        uuid.UUID
	Username       string
	CredentialType string
	Create         bool
	// ServiceAccount: the account is a service account (ADR-0153); the
	// gateway grants it sudo on the target when it sets its secret.
	ServiceAccount bool
}

// RotationOpened hands the pending password of rotation, wrapped, to the
// gateway of connection, which the decision allowed. A refused decision
// (refused true) fails the rotation instead: nothing ran.
func (s *Service) RotationOpened(ctx context.Context, org, rotation, connection uuid.UUID, refused string) (OpenedRotation, error) {
	if s.rotations == nil || s.Secrets == nil || s.Vault == nil {
		return OpenedRotation{}, ErrRotationsUnavailable
	}
	if refused != "" {
		_, err := s.rotations.FinishRotation(ctx, s.Secrets, org, rotation, []string{inventory.RotationRunning},
			RotationFailed, refused, nil, nil)
		return OpenedRotation{}, err
	}
	r, err := s.rotations.GetRotation(ctx, org, rotation)
	if err != nil {
		return OpenedRotation{}, err
	}
	var push *Push
	if r.Via != nil {
		username, credentialType, err := s.rotations.RotationTarget(ctx, org, rotation)
		if err != nil {
			return OpenedRotation{}, err
		}
		push = &Push{Account: r.Account, Username: username, CredentialType: credentialType, Create: r.Create}
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT service_account FROM accounts WHERE org_id = $1 AND id = $2", org, r.Account).
				Scan(&push.ServiceAccount)
		}); err != nil {
			return OpenedRotation{}, err
		}
	}
	w, _, err := s.rotations.CheckoutRotation(ctx, s.Vault, org, rotation, connection)
	if err != nil {
		return OpenedRotation{}, err
	}
	return OpenedRotation{NewSecret: w, Push: push}, nil
}

// RotationKind reports what a gateway must know to make rotation: SSH
// keys (ADR-0085), account push (ADR-0086), the method and the protocol
// (ADR-0139).
func (s *Service) RotationKind(ctx context.Context, org, rotation uuid.UUID) (inventory.RotationKind, error) {
	if s.rotations == nil {
		return inventory.RotationKind{}, ErrRotationsUnavailable
	}
	return s.rotations.RotationKind(ctx, org, rotation)
}

// GatewayMakes reports whether a gateway with the capabilities of r makes
// rotation.
func (s *Service) GatewayMakes(ctx context.Context, r Request, org, rotation uuid.UUID) (bool, error) {
	k, err := s.RotationKind(ctx, org, rotation)
	if err != nil {
		return false, err
	}
	return gatewayMakes(r, k), nil
}

// gatewayMakes reports whether a gateway with the capabilities of r makes
// a rotation of kind k: a database rotation by a database gateway that
// rotates its protocol (ADR-0139); any other by an SSH gateway, one that
// rotates Windows passwords for Windows (ADR-0139), keys for keys
// (ADR-0085), pushes for pushes (ADR-0086, which covers keys too).
func gatewayMakes(r Request, k inventory.RotationKind) bool {
	switch {
	case k.Method == inventory.RotationDatabase:
		return r.DatabaseRotations && !k.Push && slices.Contains(r.DatabaseProtocols, k.Protocol)
	case r.DatabaseRotations || k.Method == "":
		return false
	case k.Method == inventory.RotationWindows && !r.WindowsRotations:
		return false
	case r.AccountPush:
		return true
	}
	return !k.Push && (k.CredentialType != inventory.CredentialSSHKey || r.KeyRotations)
}

// RotationResult records the outcome a gateway reports for the rotation
// its connection made: RotationSucceeded, RotationFailed or
// RotationUncertain. The connection must be the gateway's, and the
// rotation still running.
func (s *Service) RotationResult(ctx context.Context, org, connection uuid.UUID, gateway, outcome, reason string) error {
	if s.rotations == nil || s.Secrets == nil {
		return ErrRotationsUnavailable
	}
	if outcome != RotationSucceeded && outcome != RotationFailed && outcome != RotationUncertain {
		return ErrState
	}
	if reason != "" && !reasonOK(reason) {
		return ErrState
	}
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		_, err := lockConn(ctx, tx, org, connection, gateway)
		return err
	}); err != nil {
		return err
	}
	id, err := s.rotations.RotationOfConnection(ctx, org, connection)
	if errors.Is(err, iam.ErrNotFound) {
		return ErrState
	} else if err != nil {
		return err
	}
	_, err = s.rotations.FinishRotation(ctx, s.Secrets, org, id, []string{inventory.RotationRunning}, outcome, reason,
		&audit.Actor{Type: audit.ActorSystem, Display: gateway}, nil)
	if errors.Is(err, inventory.ErrRotationState) {
		return ErrState
	}
	return err
}

// SweepRotations ends the rotations nobody will report (inventory.Store
// SweepRotations): pending ones once their ticket can no longer be
// redeemed, running ones after RotationRunningFor.
func (s *Service) SweepRotations(ctx context.Context) (int, error) {
	if s.rotations == nil || s.Secrets == nil {
		return 0, nil
	}
	n, err := s.rotations.SweepRotations(ctx, s.Secrets, TicketTTL+time.Minute, RotationRunningFor)
	if err != nil {
		return n, fmt.Errorf("rotations: %w", err)
	}
	return n, nil
}
