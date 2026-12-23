// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// A service account rotates its own secret as soon as a person stores it
// (ADR-0153), so that the secret a person typed is not the one in use.
// The rotation waits in the queue of module rotations under
// ServiceAccountModule, runs as that person and is decided like any
// rotation of a service account: on the state of the organization, the
// person, the asset and the account, by a member who may still change
// secrets when a gateway claims it.

// ServiceAccountModule names the rotations of service accounts in the
// queue of module rotations.
const ServiceAccountModule = "service-accounts"

// ServiceRotationStored is the reference of the rotation asked for when a
// service account's secret is stored.
const ServiceRotationStored = "secret-stored"

// RotateServiceAccount asks for the rotation of account by user with
// reference. It does nothing for an account that is not an active service
// account with a secret, and leaves a rotation already open as it is.
func (s *Service) RotateServiceAccount(ctx context.Context, org, account uuid.UUID, user iam.User, reference string) error {
	if s.rotations == nil || s.Secrets == nil || s.Vault == nil {
		return nil
	}
	var service bool
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT service_account AND status = 'active' AND secret_ref IS NOT NULL FROM accounts
			WHERE org_id = $1 AND id = $2`, org, account).Scan(&service)
	}); err != nil || !service {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	_, err := s.BeginModuleRotation(ctx, org, account, user, inventory.RotationOptions{Module: ServiceAccountModule, Reference: reference})
	if errors.Is(err, inventory.ErrRotationOpen) {
		return nil
	}
	return err
}
