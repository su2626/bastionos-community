// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Sign-in through an access relay (ADR-0043). Only an external member of
// the relay's organization comes in, with a second factor; a session
// opened through a relay is marked with it and only the gateway accepts
// it (AuthenticateGateway).

// Reasons a user may not work through a relay, as audited.
const (
	RelayUnavailable    = "relay unavailable"
	RelayNotExternal    = "not external"
	RelayAdministrator  = "installation administrator"
	RelayFrozen         = "frozen"
	relayNoSecondFactor = "no second factor"
)

// RelayOrg returns the organization of relay while the relay and its
// organization are active, uuid.Nil otherwise.
func (s *Service) RelayOrg(ctx context.Context, relay uuid.UUID) (uuid.UUID, error) {
	var org *uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT bastionos_relay_org($1)", relay).Scan(&org)
	})
	if err != nil || org == nil {
		return uuid.Nil, err
	}
	return *org, nil
}

// RelayCheck tells whether user may work through relay now: it returns
// the relay's organization, and the reason they may not ("" when they
// may). They may when the relay and its organization are active, they are
// an external member of that organization, they are not a member of the
// system organization (installation administrators never come in from
// outside), and no freeze of panic mode covers them.
func (s *Service) RelayCheck(ctx context.Context, user, relay uuid.UUID) (uuid.UUID, string, error) {
	org, err := s.RelayOrg(ctx, relay)
	if err != nil {
		return uuid.Nil, "", err
	}
	if org == uuid.Nil {
		return uuid.Nil, RelayUnavailable, nil
	}
	orgs, err := s.iam.UserOrganizations(ctx, user)
	if err != nil {
		return uuid.Nil, "", err
	}
	if slices.Contains(orgs, store.SystemOrgID) {
		return org, RelayAdministrator, nil
	}
	var external, frozen bool
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT external FROM org_members WHERE org_id = $1 AND user_id = $2", org, user).Scan(&external)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Panic mode (ADR-0046): a freeze of the installation, of the
		// organization or of the user shuts them out from outside too.
		frozen, err = panicmode.FrozenTx(ctx, tx, org, user, uuid.Nil)
		return err
	})
	if err != nil {
		return uuid.Nil, "", err
	}
	switch {
	case !external:
		return org, RelayNotExternal, nil
	case frozen:
		return org, RelayFrozen, nil
	}
	return org, "", nil
}

// relayData adds the relay c came through to audit data.
func relayData(data map[string]any, c Client) map[string]any {
	if c.Relay != uuid.Nil {
		data["relay_id"] = c.Relay.String()
	}
	return data
}
