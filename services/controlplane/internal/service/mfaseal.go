// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"errors"
	"fmt"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// mfaSealer returns what seals TOTP seeds (ADR-0022, amended):
//
//   - BASTION_MFA_SEAL=local (default): AES-256-GCM under the key of
//     BASTION_MFA_SEED_KEY_FILE. Second factors never depend on OpenBao.
//   - BASTION_MFA_SEAL=openbao: the Transit key mfa-seeds, as before.
//
// Seeds sealed by the other sealer still open while it is configured, so
// an installation can switch without users enrolling again. It returns nil
// (nobody can enrol, a warning is logged) only when administrators are not
// required to enrol; when they are, a missing key stops the start-up
// rather than leaving administrators without a second factor.
func mfaSealer(a *app.App, bao *openbao.Client, required bool) (mfa.Sealer, error) {
	var local *mfa.LocalSealer
	if raw := a.Config.Secret("MFA_SEED_KEY"); raw != "" {
		key, err := mfa.ParseLocalKey(raw)
		if err != nil {
			return nil, fmt.Errorf("BASTION_MFA_SEED_KEY_FILE: %w", err)
		}
		if local, err = mfa.NewLocalSealer(key); err != nil {
			return nil, err
		}
	}
	if err := a.Config.Err(); err != nil {
		return nil, err
	}
	var transit mfa.Sealer
	if bao != nil {
		transit = vault.NewTransit(bao, openbao.TransitKeyMFASeeds)
	}
	s := &mfa.Sealers{Local: local, Transit: transit}
	switch mode := a.Config.String("MFA_SEAL", "local"); mode {
	case "local":
		if local == nil {
			if required {
				return nil, errors.New("BASTION_MFA_SEED_KEY_FILE is required: users must enrol a second factor (BASTION_MFA_REQUIRE_USERS, BASTION_MFA_REQUIRE_ADMINS) and their TOTP seeds are encrypted with this key; create it with `openssl rand -hex 32`")
			}
			a.Logger.Warn("second factors are unavailable: BASTION_MFA_SEED_KEY_FILE is not set")
			return nil, nil
		}
		s.Primary = local
	case "openbao":
		if transit == nil {
			return nil, errors.New("BASTION_MFA_SEAL=openbao needs OpenBao (BASTION_OPENBAO_AUTH_METHOD)")
		}
		s.Primary = transit
	default:
		return nil, fmt.Errorf("BASTION_MFA_SEAL: %q is neither local nor openbao", mode)
	}
	return s, nil
}
