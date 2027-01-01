// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"fmt"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// runResealMFA is "admin reseal-mfa" (ADR-0022, amended): TOTP seeds that
// OpenBao Transit sealed (enrolled with BASTION_MFA_SEAL=openbao, or
// before the local key existed) are sealed again with the local key of
// BASTION_MFA_SEED_KEY_FILE. Second factors then no longer depend on that
// OpenBao. Run it before an OpenBao is replaced or emptied: once its
// Transit key is gone, those seeds cannot be opened and each user has to
// be reset (admin reset-mfa).
func runResealMFA(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(env.Stderr, adminUsage())
		return 2
	}
	raw := env.Config.Secret("MFA_SEED_KEY")
	baoCfg := openbao.Load(env.Config)
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	if raw == "" {
		env.Logger.Error("reseal-mfa needs the local key: BASTION_MFA_SEED_KEY_FILE")
		return 1
	}
	key, err := mfa.ParseLocalKey(raw)
	var local *mfa.LocalSealer
	if err == nil {
		local, err = mfa.NewLocalSealer(key)
	}
	if err != nil {
		env.Logger.Error("BASTION_MFA_SEED_KEY_FILE", "error", err.Error())
		return 1
	}
	if baoCfg == nil || baoCfg.AuthMethod == "" {
		env.Logger.Error("reseal-mfa needs the OpenBao that sealed the seeds (BASTION_OPENBAO_ADDR and BASTION_OPENBAO_AUTH_METHOD)")
		return 1
	}
	bao, err := openbao.NewClient(baoCfg, Name, env.Logger)
	if err == nil {
		err = bao.LoginWithRetry(ctx, baoCfg.StartupTimeout)
	}
	if err != nil {
		env.Logger.Error("openbao", "error", err.Error())
		return 1
	}
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorSystem, Display: "controlplane admin reseal-mfa"})
	seal := &mfa.Sealers{Primary: local, Local: local, Transit: vault.NewTransit(bao, openbao.TransitKeyMFASeeds)}
	res, err := mfa.New(db, seal).ResealLocal(ctx, local)
	if err != nil {
		env.Logger.Error("reseal-mfa failed", "error", err.Error(), "resealed", res.Resealed)
		return 1
	}
	if n := len(res.Unreadable); n > 0 {
		env.Logger.Warn("seeds that OpenBao no longer opens: reset these users with admin reset-mfa", "users", n)
	}
	if code := writeJSON(env.Stdout, res); code != 0 {
		return code
	}
	if len(res.Unreadable) > 0 {
		return 3
	}
	return 0
}
