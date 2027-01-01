// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Sealing OpenBao with the full freeze, unsealing it from the panic page,
// and the installation settings (ADR-0047).

// OpenBaoSeal is what panic mode asks of OpenBao (an *openbao.Client).
type OpenBaoSeal interface {
	Seal(ctx context.Context) error
	CanSeal(ctx context.Context) (bool, error)
	SealStatus(ctx context.Context) (openbao.SealStatus, error)
	Unseal(ctx context.Context, key string) (openbao.SealStatus, error)
}

// sealCache is how long a seal status is reused: every console asks for
// the panic status.
const sealCache = 5 * time.Second

func (s *Server) forgetSeal() {
	s.sealMu.Lock()
	s.sealAt = time.Time{}
	s.sealMu.Unlock()
}

// sealStatus returns OpenBao's seal status, nil when it did not answer.
func (s *Server) sealStatus(ctx context.Context) *openbao.SealStatus {
	s.sealMu.Lock()
	defer s.sealMu.Unlock()
	if !s.sealAt.IsZero() && time.Since(s.sealAt) < sealCache {
		return s.seal
	}
	sctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	st, err := s.OpenBao.SealStatus(sctx)
	s.sealAt, s.seal = time.Now(), nil
	if err == nil {
		s.seal = &st
	}
	return s.seal
}

func toAPIOpenBao(allowed bool, st *openbao.SealStatus) apigen.PanicOpenBao {
	out := apigen.PanicOpenBao{Configured: true, SealAllowed: allowed}
	reachable := st != nil
	out.Reachable = &reachable
	if st != nil {
		// Sealed is said of the whole OpenBao, never of one node.
		sealed, partly := st.Sealed && !st.Partial, st.Sealed && st.Partial
		out.PartlySealed, out.SelfUnsealing = &partly, &st.SelfUnsealing
		out.Sealed, out.Progress, out.Threshold = &sealed, &st.Progress, &st.Threshold
	}
	return out
}

func seedsRefusal(n int) string {
	return fmt.Sprintf("%d authenticator app(s) are still kept in OpenBao (sealed when BASTION_MFA_SEAL was openbao): "+
		"sealing would keep those users from signing in. They must set up their app again first.", n)
}

// sealRefusal is why this installation cannot seal OpenBao now, "" when it
// can.
func (s *Server) sealRefusal(ctx context.Context) (string, error) {
	if s.OpenBaoSealRefusal != "" {
		return s.OpenBaoSealRefusal, nil
	}
	n, err := s.Panic.SeedsInOpenBao(ctx)
	if err != nil || n == 0 {
		return "", err
	}
	return seedsRefusal(n), nil
}

// openBaoState is the seal of OpenBao as the panic page shows it.
func (s *Server) openBaoState(ctx context.Context) (apigen.PanicOpenBao, error) {
	if s.OpenBao == nil {
		return apigen.PanicOpenBao{}, nil
	}
	st, err := s.Panic.Settings(ctx)
	if err != nil {
		return apigen.PanicOpenBao{}, err
	}
	refusal, err := s.sealRefusal(ctx)
	if err != nil {
		return apigen.PanicOpenBao{}, err
	}
	return toAPIOpenBao(st.OpenBaoSealAllowed && refusal == "", s.sealStatus(ctx)), nil
}

// sealKeep is the wait between two checks of KeepSealed.
const sealKeep = 10 * time.Second

// KeepSealed seals again what opens while a full freeze that covers OpenBao
// lasts: a node out of reach when the freeze was asked, or one whose host
// restarted (the bundled OpenBao opens by itself at each start). Alone and
// without the others, such a node still answers with its secrets.
func (s *Server) KeepSealed(ctx context.Context) {
	tick := time.NewTicker(sealKeep)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.KeepSealedOnce(ctx)
		}
	}
}

// KeepSealedOnce is one check of KeepSealed.
func (s *Server) KeepSealedOnce(ctx context.Context) {
	if s.OpenBao == nil || s.Panic == nil {
		return
	}
	id, err := s.Panic.SealingFreeze(ctx)
	if err != nil || id == uuid.Nil {
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("full freeze: keeping OpenBao sealed", "error", err.Error())
		}
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := s.OpenBao.SealStatus(sctx)
	if err != nil || (st.Sealed && !st.Partial) {
		return
	}
	defer s.forgetSeal()
	if err := s.OpenBao.Seal(sctx); err != nil {
		// Said once per change: the same node may stay out of reach.
		s.sealMu.Lock()
		again := s.sealErr == err.Error()
		s.sealErr = err.Error()
		s.sealMu.Unlock()
		if !again && ctx.Err() == nil {
			s.Log.Error("full freeze: OpenBao is not sealed whole", "freeze_id", id, "error", err.Error())
		}
		return
	}
	s.sealMu.Lock()
	s.sealErr = ""
	s.sealMu.Unlock()
	s.Log.Warn("full freeze: OpenBao sealed again", "freeze_id", id)
}

// UnsealOpenBao implements POST /panic/openbao/unseal.
func (s *Server) UnsealOpenBao(ctx context.Context, req apigen.UnsealOpenBaoRequestObject) (apigen.UnsealOpenBaoResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	q, err := s.Panic.Quorum(ctx)
	if err != nil {
		return nil, err
	}
	if !q.IsHolder(p.User.ID) {
		install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
		if err != nil {
			return nil, err
		}
		if !install.Has(authz.InstallPanicRead) {
			return panicForbidden, nil
		}
	}
	if s.OpenBao == nil {
		return panicProblem(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "OpenBao is not configured", "")), nil
	}
	key := strings.TrimSpace(req.Body.Key)
	if key == "" {
		return panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Give an unseal key.")), nil
	}
	if !s.Auth.AllowAttempt(clientFrom(ctx)) {
		return panicAttempts, nil
	}
	settings, err := s.Panic.Settings(ctx)
	if err != nil {
		return nil, err
	}
	uctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	st, uerr := s.OpenBao.Unseal(uctx, key)
	cancel()
	s.forgetSeal()
	attempt := panicmode.UnsealAttempt{Sealed: st.Sealed, Progress: st.Progress, Threshold: st.Threshold}
	if uerr != nil {
		// The status only: OpenBao's text could quote the key.
		attempt.Error, attempt.Sealed = uerr.Error(), true
	}
	if err := s.Panic.RecordUnseal(ctx, actorOf(p, ""), attempt); err != nil {
		return nil, err
	}
	if uerr != nil {
		s.Log.Warn("openbao unseal key refused", "by", p.User.ID, "error", uerr.Error())
		var se *openbao.StatusError
		if errors.As(uerr, &se) && se.Code >= 400 && se.Code < 500 {
			return panicProblem(newProblem(http.StatusBadRequest, "INVALID_KEY", "OpenBao refused the key",
				"Check that it is one of OpenBao's unseal keys, not a BastionOS lift key.")), nil
		}
		return panicProblem(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "OpenBao cannot be reached", "")), nil
	}
	if !st.Sealed {
		s.Log.Warn("openbao unsealed from the console", "by", p.User.ID)
	}
	refusal, err := s.sealRefusal(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.UnsealOpenBao200JSONResponse(toAPIOpenBao(settings.OpenBaoSealAllowed && refusal == "", &st)), nil
}

func (s *Server) toAPISettings(ctx context.Context, st panicmode.Settings) (apigen.InstallationSettings, error) {
	out := apigen.InstallationSettings{GatewayLossLimitSeconds: st.GatewayLossLimit, OpenbaoSealAllowed: st.OpenBaoSealAllowed,
		OpenbaoConfigured: s.OpenBao != nil, UpdatedAt: st.UpdatedAt}
	if st.UpdatedByName != "" {
		out.UpdatedByUsername = &st.UpdatedByName
	}
	refusal, err := s.sealRefusal(ctx)
	if err != nil {
		return out, err
	}
	if refusal != "" {
		out.OpenbaoSealRefusal = &refusal
	}
	if s.OpenBao != nil {
		if st := s.sealStatus(ctx); st != nil {
			out.OpenbaoSelfUnsealing = &st.SelfUnsealing
		}
	}
	if s.OpenBao != nil {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if can, err := s.OpenBao.CanSeal(cctx); err == nil {
			out.OpenbaoSealPermitted = &can
		}
	}
	return out, nil
}

// GetInstallationSettings implements GET /installation/settings.
func (s *Server) GetInstallationSettings(ctx context.Context, _ apigen.GetInstallationSettingsRequestObject) (apigen.GetInstallationSettingsResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return nil, err
	}
	if !install.Has(authz.InstallPanicRead) {
		return panicForbidden, nil
	}
	st, err := s.Panic.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.toAPISettings(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.GetInstallationSettings200JSONResponse(out), nil
}

// SetInstallationSettings implements PUT /installation/settings.
func (s *Server) SetInstallationSettings(ctx context.Context, req apigen.SetInstallationSettingsRequestObject) (apigen.SetInstallationSettingsResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return nil, err
	}
	if !install.Has(authz.InstallPanicConfigure) {
		return panicForbidden, nil
	}
	next := panicmode.Settings{GatewayLossLimit: req.Body.GatewayLossLimitSeconds, OpenBaoSealAllowed: req.Body.OpenbaoSealAllowed}
	if !next.Valid() {
		return *panicError(panicmode.ErrInvalidSettings), nil
	}
	if next.OpenBaoSealAllowed {
		if s.OpenBao == nil {
			return sealRefused("No OpenBao is configured."), nil
		}
		refusal, err := s.sealRefusal(ctx)
		if err != nil {
			return nil, err
		}
		if refusal != "" {
			return sealRefused(refusal), nil
		}
	}
	code := req.Body.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	st, err := s.Panic.SetSettings(ctx, next, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	s.forgetSeal()
	s.Log.Info("installation settings changed", "by", p.User.ID, "openbao_seal_allowed", st.OpenBaoSealAllowed)
	out, err := s.toAPISettings(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.SetInstallationSettings200JSONResponse(out), nil
}
