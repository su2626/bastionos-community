// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Rotations a premium module asks for (ADR-0077). Secrets Autopilot asks
// the core to rotate the password of an account as a user, its
// schedule's owner: the access decision must allow that user to connect
// to the account now, as for a manual rotation (ADR-0070), and is made
// again when a gateway claims the rotation. No ticket and no browser: an
// SSH gateway claims the oldest waiting rotation (ClaimRotation), changes
// the password and reports on its connection like any rotation.

// Reasons a module's rotation fails before a gateway changes anything.
const (
	RotationUserInactive = "user_inactive"
	RotationNotAllowed   = "user_not_allowed"
	RotationAccessDenied = "access_denied"
	RotationRefused      = "connection_refused"
	RotationUnavailable  = "credential_unavailable"
	// RotationPushInvalid: the account pushed to, or the one it goes
	// through, changed while the push was queued (ADR-0086).
	RotationPushInvalid = "push_via_invalid"
)

// BeginModuleRotation writes a new secret for account (a password of
// o.Length characters, 0: the default, or an SSH key, ADR-0085), as a
// pending rotation that module asked for as user, with the module's
// reference (o.Module and o.Reference). user must be an active member
// whom the access decision allows to connect to the account now (from no
// address: a policy that names source addresses does not match): to
// o.Via instead when the secret is pushed through it (ADR-0086).
func (s *Service) BeginModuleRotation(ctx context.Context, org, account uuid.UUID, user iam.User,
	o inventory.RotationOptions) (inventory.Rotation, error) {
	if o.Module == inventory.TemplatePushModule {
		return inventory.Rotation{}, iam.ErrInvalid
	}
	return s.beginQueuedRotation(audit.WithActor(ctx, moduleActor(o.Module)), org, account, user, o)
}

// BeginTemplatePush queues the push of a new secret to account, made
// from template, through the privileged account via of the same asset,
// creating the account on the target when missing (ADR-0154): asked by
// user, the administrator who applied the template, whom the access
// decision must allow to connect to via now. A gateway claims it as a
// module's rotation; the audit names user.
func (s *Service) BeginTemplatePush(ctx context.Context, org, account, via, template uuid.UUID, user iam.User) (inventory.Rotation, error) {
	if via == uuid.Nil {
		return inventory.Rotation{}, iam.ErrInvalid
	}
	return s.beginQueuedRotation(ctx, org, account, user, inventory.RotationOptions{
		Via: via, Create: true, Module: inventory.TemplatePushModule, Reference: template.String()})
}

// beginQueuedRotation is BeginModuleRotation's and BeginTemplatePush's.
func (s *Service) beginQueuedRotation(ctx context.Context, org, account uuid.UUID, user iam.User,
	o inventory.RotationOptions) (inventory.Rotation, error) {
	if s.rotations == nil || s.Secrets == nil || s.Vault == nil {
		return inventory.Rotation{}, ErrRotationsUnavailable
	}
	if o.Length != 0 && (o.Length < inventory.MinPasswordLength || o.Length > inventory.MaxPasswordLength) || o.Module == "" {
		return inventory.Rotation{}, iam.ErrInvalid
	}
	signIn := account
	if o.Via != uuid.Nil {
		signIn = o.Via
	}
	if user.Status != iam.StatusActive {
		return inventory.Rotation{}, &DeniedError{Reason: RotationUserInactive}
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return inventory.Rotation{}, err
	}
	var platform string
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.platform FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, signIn).Scan(&platform)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return inventory.Rotation{}, ErrTargetNotFound
	} else if err != nil {
		return inventory.Rotation{}, err
	}
	if inventory.RotationMethod(platform) == "" {
		return inventory.Rotation{}, inventory.ErrNotRotatable
	}
	// Decided for the protocol the gateway signs in with: a database's
	// own for a database account (ADR-0139), SSH otherwise.
	d, err := s.rotationDecision(ctx, org, user.ID, account, signIn, inventory.RotationProtocol(platform), netip.Addr{}, s.now())
	if errors.Is(err, iam.ErrNotFound) {
		return inventory.Rotation{}, ErrTargetNotFound
	} else if err != nil {
		return inventory.Rotation{}, err
	}
	if !d.Allowed {
		return inventory.Rotation{}, &DeniedError{Reason: d.Reason}
	}
	if !modeAllowed(ModeRotate, d.Actions) {
		return inventory.Rotation{}, &DeniedError{Reason: "action_not_allowed"}
	}
	return s.rotations.BeginRotation(ctx, s.Secrets, org, account, user.ID, o)
}

// ModuleRotation returns a rotation module asked for, iam.ErrNotFound for
// any other.
func (s *Service) ModuleRotation(ctx context.Context, org, id uuid.UUID, module string) (inventory.Rotation, error) {
	if s.rotations == nil {
		return inventory.Rotation{}, ErrRotationsUnavailable
	}
	r, err := s.rotations.GetRotation(ctx, org, id)
	if err != nil {
		return inventory.Rotation{}, err
	}
	if r.Module != module {
		return inventory.Rotation{}, iam.ErrNotFound
	}
	return r, nil
}

func moduleActor(module string) audit.Actor {
	return audit.Actor{Type: audit.ActorSystem, ID: "module/" + module, Display: module}
}

// maxQueueScan is the most queued rotations one claim reads: the queue
// function's own bound (migration 0065).
const maxQueueScan = 100

// ClaimedRotation is a module's rotation a gateway claimed: the
// connection decided for it and the new password, wrapped.
type ClaimedRotation struct {
	Grant       Grant
	Rotation    inventory.Rotation
	NewPassword openbao.WrappedSecret
	// Push is set for a pushed rotation (ADR-0086).
	Push *Push
	// Method is how the gateway makes it and Protocol what it signs in
	// with (ADR-0139).
	Method, Protocol string
}

// ClaimRotation hands the oldest module rotation waiting for a gateway to
// the gateway of r (its Gateway, Instance, Peer and capabilities), decided
// for the user the rotation runs as. It reports false when none waits. A
// rotation that cannot run (the user left, the decision refuses it, the
// password cannot be handed out) fails, audited, and the next one is
// tried.
func (s *Service) ClaimRotation(ctx context.Context, r Request) (ClaimedRotation, bool, error) {
	if s.rotations == nil || s.Secrets == nil || s.Vault == nil {
		return ClaimedRotation{}, false, nil
	}
	// The oldest first. Rotations this gateway leaves to another (keys,
	// for a gateway that rotates passwords only) stay queued: past a full
	// page of them, a longer page is read, up to maxQueueScan.
	skipped := map[uuid.UUID]bool{}
	for limit := 10; ; limit = min(limit*4, maxQueueScan) {
		queued, err := s.rotations.QueuedRotations(ctx, limit)
		if err != nil {
			return ClaimedRotation{}, false, err
		}
		for _, q := range queued {
			if skipped[q.ID] {
				continue
			}
			// A gateway leaves what it does not make (keys, pushes) to
			// one that does.
			kind, err := s.RotationKind(ctx, q.Org, q.ID)
			if err != nil && !errors.Is(err, iam.ErrNotFound) {
				return ClaimedRotation{}, false, err
			}
			if err != nil || !gatewayMakes(r, kind) {
				skipped[q.ID] = true
				continue
			}
			rot, claimed, err := s.rotations.ClaimQueuedRotation(ctx, q.Org, q.ID)
			if err != nil {
				return ClaimedRotation{}, false, err
			}
			if !claimed {
				continue // another gateway took it
			}
			fail := func(reason string) error {
				_, err := s.rotations.FinishRotation(ctx, s.Secrets, rot.Org, rot.ID, []string{inventory.RotationRunning},
					RotationFailed, reason, nil, nil)
				if errors.Is(err, inventory.ErrRotationState) {
					return nil
				}
				return err
			}
			user, err := s.iam.GetUser(ctx, rot.RequestedBy)
			if errors.Is(err, iam.ErrNotFound) || (err == nil && user.Status != iam.StatusActive) {
				if err := fail(RotationUserInactive); err != nil {
					return ClaimedRotation{}, false, err
				}
				continue
			} else if err != nil {
				return ClaimedRotation{}, false, err
			}
			// The owner must still be allowed to change secrets: a role
			// withdrawn since the rotation was asked for stops it.
			allowed := false
			if s.Permissions != nil {
				perms, err := s.Permissions.Permissions(ctx, rot.Org, user)
				if err != nil {
					return ClaimedRotation{}, false, err
				}
				allowed = perms.Has(authz.SecretsWrite)
			}
			if !allowed {
				if err := fail(RotationNotAllowed); err != nil {
					return ClaimedRotation{}, false, err
				}
				continue
			}
			req := r
			signIn := rot.Account
			if rot.Via != nil {
				signIn = *rot.Via
			}
			// On a service account, BastionOS's own connection (ADR-0153).
			if err := s.db.InOrg(ctx, rot.Org, func(tx pgx.Tx) (err error) {
				req.Internal, req.DecideFor, err = internalRotation(ctx, tx, rot.Org, rot.Account, signIn)
				return err
			}); err != nil {
				return ClaimedRotation{}, false, err
			}
			req.User, req.Session, req.Org, req.Account, req.Target = user, uuid.Nil, rot.Org, signIn, Target{}
			req.Protocol, req.Client, req.Relay, req.NeedsConnect = kind.Protocol, netip.Addr{}, nil, true
			if kind.Method == inventory.RotationDatabase {
				// As a client's session (ADR-0139): actions enforced, and
				// no certificate account (never rotated).
				req.EnforcesActions = true
			}
			// A rotation is no one's connection: nobody confirms it (ADR-0138).
			req.Confirmed = true
			g, err := s.Authorize(ctx, req)
			if err != nil {
				reason := RotationRefused
				var denied *DeniedError
				if errors.As(err, &denied) {
					reason = RotationAccessDenied
				}
				// Whatever refused it, nothing ran: the rotation fails.
				if ferr := fail(reason); ferr != nil {
					return ClaimedRotation{}, false, ferr
				}
				continue
			}
			w, err := s.RotationOpened(ctx, rot.Org, rot.ID, g.ID, "")
			if err != nil {
				reason := RotationUnavailable
				if errors.Is(err, inventory.ErrPushVia) {
					reason = RotationPushInvalid
				}
				ferr := fail(reason)
				eerr := s.End(context.WithoutCancel(ctx), rot.Org, g.ID, r.Gateway, true, RotationUnavailable)
				if ferr != nil {
					return ClaimedRotation{}, false, ferr
				}
				if eerr != nil {
					return ClaimedRotation{}, false, eerr
				}
				continue
			}
			return ClaimedRotation{Grant: g, Rotation: rot, NewPassword: w.NewSecret, Push: w.Push, Method: kind.Method, Protocol: kind.Protocol}, true, nil
		}
		if len(queued) < limit || len(skipped) == 0 || limit >= maxQueueScan {
			return ClaimedRotation{}, false, nil
		}
	}
}
