// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Panic mode (ADR-0027, ADR-0046).

// panicProblem answers any panic-mode operation with a problem.
type panicProblem apigen.Problem

func (p panicProblem) write(w http.ResponseWriter) error {
	WriteProblem(w, apigen.Problem(p))
	return nil
}

func (p panicProblem) VisitGetPanicStatusResponse(w http.ResponseWriter) error     { return p.write(w) }
func (p panicProblem) VisitFreezeInstallationResponse(w http.ResponseWriter) error { return p.write(w) }
func (p panicProblem) VisitListInstallationFreezesResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p panicProblem) VisitGetPanicQuorumResponse(w http.ResponseWriter) error   { return p.write(w) }
func (p panicProblem) VisitSetPanicQuorumResponse(w http.ResponseWriter) error   { return p.write(w) }
func (p panicProblem) VisitGeneratePanicKeyResponse(w http.ResponseWriter) error { return p.write(w) }
func (p panicProblem) VisitPresentPanicKeyResponse(w http.ResponseWriter) error  { return p.write(w) }
func (p panicProblem) VisitListFreezesResponse(w http.ResponseWriter) error      { return p.write(w) }
func (p panicProblem) VisitCreateFreezeResponse(w http.ResponseWriter) error     { return p.write(w) }
func (p panicProblem) VisitLiftFreezeResponse(w http.ResponseWriter) error       { return p.write(w) }
func (p panicProblem) VisitUnsealOpenBaoResponse(w http.ResponseWriter) error    { return p.write(w) }
func (p panicProblem) VisitGetInstallationSettingsResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p panicProblem) VisitSetInstallationSettingsResponse(w http.ResponseWriter) error {
	return p.write(w)
}

var (
	panicForbidden   = panicProblem(errForbidden)
	panicNotFound    = panicProblem(errNotFound)
	panicUnavailable = panicProblem(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Panic mode unavailable", "No database is configured."))
	panicInvalidCode = panicProblem(newProblem(http.StatusUnauthorized, "INVALID_CODE", "Invalid code", ""))
	panicCodeNeeded  = panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
		"Give a current code of your authenticator app."))
	panicNoMFA = panicProblem(newProblem(http.StatusForbidden, "MFA_REQUIRED", "Authenticator app required",
		"Set up an authenticator app first: lifting and key holders need it."))
	panicMFAUnavailable = panicProblem(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Second factor unavailable",
		"The second factor cannot be checked; use the break-glass command."))
	panicAttempts = panicProblem(newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", "Retry in a minute."))
	panicReason   = panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
		"The reason must hold 1 to 500 characters and no control character."))
	panicAlready = panicProblem(newProblem(http.StatusConflict, "ALREADY_FROZEN", "Already frozen", ""))
	panicLifted  = panicProblem(newProblem(http.StatusConflict, "LIFTED", "Freeze already lifted", ""))
	// panicFrozen is the answer to a change while the installation is frozen.
	panicFrozen = panicProblem(frozenProblem())
)

func sealRefused(why string) panicProblem {
	return panicProblem(newProblem(http.StatusConflict, "SEAL_NOT_ALLOWED", "Sealing OpenBao is not allowed", why))
}

func frozenProblem() apigen.Problem {
	return newProblem(http.StatusLocked, "FROZEN", "Installation frozen",
		"Panic mode froze the installation: nothing can change until the key holders lift it.")
}

// panicCaller is the caller of a panic operation, with their session.
func (s *Server) panicCaller(ctx context.Context) (auth.Principal, bool) {
	if s.Panic == nil || s.Authz == nil {
		return auth.Principal{}, false
	}
	return PrincipalFrom(ctx)
}

// secondFactor checks code for p. With required false, a user without an
// authenticator app passes without one (triggering a freeze). It returns
// the proof to commit with the action, the method for the audit, or the
// problem to answer.
func (s *Server) secondFactor(ctx context.Context, p auth.Principal, code *string, required bool) (panicmode.Proof, string, *panicProblem, error) {
	if s.MFA == nil {
		if required {
			return nil, "", &panicMFAUnavailable, nil
		}
		return nil, "none", nil, nil
	}
	st, err := s.MFA.Status(ctx, p.User.ID)
	if err != nil {
		return nil, "", nil, err
	}
	// While RADIUS is the second factor, its code confirms too
	// (ADR-0102).
	remote, err := s.MFA.RemoteActive(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	if !st.TOTP && !remote {
		if required {
			return nil, "", &panicNoMFA, nil
		}
		return nil, "none", nil, nil
	}
	if code == nil {
		return nil, "", &panicCodeNeeded, nil
	}
	release, held := s.beginCode(ctx, p)
	if held != nil {
		problem := panicProblem(*held)
		return nil, "", &problem, nil
	}
	defer release()
	if !s.Auth.AllowAttempt(clientFrom(ctx)) {
		return nil, "", &panicAttempts, nil
	}
	proof, err := s.MFA.PrepareCode(ctx, p.User, *code, false)
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		if err := s.Auth.SecondFactorFailed(ctx, p, clientFrom(ctx)); err != nil {
			return nil, "", nil, err
		}
		return nil, "", &panicInvalidCode, nil
	case errors.Is(err, mfa.ErrUnavailable):
		s.Log.Warn("second factor unavailable", "error", err.Error())
		return nil, "", &panicMFAUnavailable, nil
	case errors.Is(err, mfa.ErrSeedUnreadable), errors.Is(err, mfa.ErrSealedForAnother):
		s.Log.Warn("second factor unreadable: its seed no longer opens, reset it", "user_id", p.User.ID.String())
		unreadable := panicProblem(errSeedUnreadable)
		return nil, "", &unreadable, nil
	case errors.Is(err, mfa.ErrNotEnrolled):
		return nil, "", &panicNoMFA, nil
	case err != nil:
		return nil, "", nil, err
	}
	s.Auth.CodeAccepted(p)
	return proof, proof.Method, nil, nil
}

func actorOf(p auth.Principal, method string) panicmode.Actor {
	return panicmode.Actor{User: p.User.ID, Username: p.User.Username, Session: p.Session.ID, SecondFactor: method}
}

// panicError maps an error of the store to a problem; nil when unknown.
func panicError(err error) *panicProblem {
	var p panicProblem
	var seeds *panicmode.SeedsInOpenBaoError
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		p = panicInvalidCode
	case errors.Is(err, panicmode.ErrInvalidReason):
		p = panicReason
	case errors.Is(err, panicmode.ErrInvalid):
		p = panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
			"Give user_id with scope user, asset_id with scope asset, neither with organization."))
	case errors.Is(err, panicmode.ErrNotFound):
		p = panicNotFound
	case errors.Is(err, panicmode.ErrAlreadyFrozen):
		p = panicAlready
	case errors.Is(err, panicmode.ErrLifted):
		p = panicLifted
	case errors.Is(err, panicmode.ErrInstallationFrozen):
		p = panicFrozen
	case errors.As(err, &seeds):
		p = sealRefused(seedsRefusal(seeds.N))
	case errors.Is(err, panicmode.ErrSealNotAllowed):
		p = sealRefused("Allow it in the installation settings first, for an OpenBao dedicated to BastionOS.")
	case errors.Is(err, panicmode.ErrInvalidSettings):
		p = panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid settings",
			"The loss limit is 0 (never) or 30 to 86400 seconds."))
	case errors.Is(err, panicmode.ErrNoQuorum):
		p = panicProblem(newProblem(http.StatusConflict, "NO_QUORUM", "No key holders chosen", ""))
	case errors.Is(err, panicmode.ErrNotHolder):
		p = panicProblem(newProblem(http.StatusForbidden, "NOT_KEY_HOLDER", "You hold no key of the current quorum", ""))
	case errors.Is(err, panicmode.ErrInvalidKey):
		p = panicProblem(newProblem(http.StatusForbidden, "INVALID_KEY", "Invalid key", ""))
	case errors.Is(err, panicmode.ErrKeyExists):
		p = panicProblem(newProblem(http.StatusConflict, "KEY_EXISTS", "Your key was already generated",
			"A new key comes with a new quorum."))
	case errors.Is(err, panicmode.ErrNothingPending):
		p = panicProblem(newProblem(http.StatusConflict, "NOTHING_PENDING", "Nothing to lift or approve", ""))
	case errors.Is(err, panicmode.ErrInvalidHolders):
		p = panicProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid holders",
			"Choose 2 to 10 distinct active users who have an authenticator app, and a threshold between 2 and their number."))
	default:
		return nil
	}
	return &p
}

func toAPIFreeze(f panicmode.Freeze) apigen.PanicFreeze {
	out := apigen.PanicFreeze{Id: f.ID, Scope: apigen.PanicFreezeScope(f.Scope), Reason: f.Reason, CreatedAt: f.CreatedAt,
		CreatedBy: f.CreatedBy, LiftedAt: f.LiftedAt, LiftedBy: f.LiftedBy}
	if f.Org != uuid.Nil {
		out.OrgId = &f.Org
	}
	if f.User != uuid.Nil {
		out.UserId = &f.User
	}
	if f.Asset != uuid.Nil {
		out.AssetId = &f.Asset
	}
	str := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	out.Username, out.AssetName, out.CreatedByUsername, out.LiftedByUsername = str(f.Username), str(f.AssetName), str(f.CreatedByName), str(f.LiftedByName)
	out.LiftReason = str(f.LiftReason)
	if f.LiftMethod != "" {
		m := apigen.PanicFreezeLiftMethod(f.LiftMethod)
		out.LiftMethod = &m
	}
	return out
}

func toAPIProgress(p *panicmode.Progress) *apigen.PanicProgress {
	if p == nil {
		return nil
	}
	out := &apigen.PanicProgress{Purpose: apigen.PanicProgressPurpose(p.Purpose), Threshold: p.Threshold, Done: p.Done}
	if !p.ExpiresAt.IsZero() && !p.Done {
		e := p.ExpiresAt
		out.ExpiresAt = &e
	}
	out.Presented = make([]struct {
		At       time.Time   `json:"at"`
		UserId   apigen.UUID `json:"user_id"`
		Username string      `json:"username"`
	}, 0, len(p.Presented))
	for _, h := range p.Presented {
		out.Presented = append(out.Presented, struct {
			At       time.Time   `json:"at"`
			UserId   apigen.UUID `json:"user_id"`
			Username string      `json:"username"`
		}{At: h.At, UserId: h.User, Username: h.Username})
	}
	return out
}

func toAPIHolders(hs []panicmode.Holder) []apigen.PanicHolder {
	out := make([]apigen.PanicHolder, 0, len(hs))
	for _, h := range hs {
		ph := apigen.PanicHolder{UserId: h.User, Username: h.Username, HasKey: h.KeyCreatedAt != nil, KeyCreatedAt: h.KeyCreatedAt}
		if h.DisplayName != "" {
			d := h.DisplayName
			ph.DisplayName = &d
		}
		out = append(out, ph)
	}
	return out
}

func toAPIQuorum(q panicmode.Quorum) apigen.PanicQuorum {
	out := apigen.PanicQuorum{Configured: q.Configured, Armed: q.Armed, Holders: toAPIHolders(q.Holders), Lift: toAPIProgress(q.Lift)}
	if q.Configured {
		g, t, at := q.Generation, q.Threshold, q.ConfiguredAt
		out.Generation, out.Threshold, out.ConfiguredAt = &g, &t, &at
	}
	if p := q.Proposal; p != nil {
		out.Proposal = &struct {
			Holders    []apigen.PanicHolder  `json:"holders"`
			Id         apigen.UUID           `json:"id"`
			Progress   *apigen.PanicProgress `json:"progress,omitempty"`
			ProposedAt time.Time             `json:"proposed_at"`
			Threshold  int                   `json:"threshold"`
		}{Holders: toAPIHolders(p.Holders), Id: p.ID, Progress: toAPIProgress(p.Progress), ProposedAt: p.ProposedAt, Threshold: p.Threshold}
	}
	return out
}

// GetPanicStatus implements GET /panic.
func (s *Server) GetPanicStatus(ctx context.Context, _ apigen.GetPanicStatusRequestObject) (apigen.GetPanicStatusResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	full, err := s.Panic.InstallationFrozen(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.PanicStatus{Frozen: full != nil}
	if full != nil {
		at := full.CreatedAt
		out.FrozenAt = &at
		install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
		if err != nil {
			return nil, err
		}
		if install.Has(authz.InstallPanicRead) {
			f := toAPIFreeze(*full)
			out.Freeze = &f
		}
	}
	q, err := s.Panic.Quorum(ctx)
	if err != nil {
		return nil, err
	}
	holder := q.IsHolder(p.User.ID)
	if holder {
		t := true
		out.KeyHolder = &t
	}
	// The seal of OpenBao, for those who may send unseal keys.
	may := holder
	if !may {
		install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
		if err != nil {
			return nil, err
		}
		may = install.Has(authz.InstallPanicRead)
	}
	if may {
		ob, err := s.openBaoState(ctx)
		if err != nil {
			return nil, err
		}
		out.Openbao = &ob
	}
	return apigen.GetPanicStatus200JSONResponse(out), nil
}

// FreezeInstallation implements POST /panic/freeze.
func (s *Server) FreezeInstallation(ctx context.Context, req apigen.FreezeInstallationRequestObject) (apigen.FreezeInstallationResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return nil, err
	}
	if !install.Has(authz.InstallPanicFreeze) {
		return panicForbidden, nil
	}
	if !panicmode.ValidReason(req.Body.Reason) {
		return panicReason, nil
	}
	proof, method, prob, err := s.secondFactor(ctx, p, req.Body.Code, false)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	var seal panicmode.Sealer
	if req.Body.Openbao != nil && *req.Body.Openbao == apigen.PanicFreezeRequestOpenbaoSeal {
		if s.OpenBao == nil {
			return sealRefused("No OpenBao is configured."), nil
		}
		if s.OpenBaoSealRefusal != "" {
			return sealRefused(s.OpenBaoSealRefusal), nil
		}
		seal = s.OpenBao.Seal
	}
	f, err := s.Panic.FreezeInstallation(ctx, req.Body.Reason, actorOf(p, method), proof, seal)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil && f.ID == uuid.Nil {
		return nil, err
	}
	if err != nil {
		// Frozen, but marking connections failed somewhere: the heartbeats
		// end them anyway.
		s.Log.Error("full freeze: marking connections failed", "error", err.Error())
	}
	s.Log.Warn("installation frozen (panic mode)", "freeze_id", f.ID, "by", p.User.ID, "connections", f.Terminated, "sessions", f.SessionsRevoked,
		"openbao", f.OpenBao)
	out := toAPIFreeze(f)
	out.ConnectionsTerminated, out.SessionsRevoked = &f.Terminated, &f.SessionsRevoked
	if f.OpenBao != "" {
		s.forgetSeal()
		o := apigen.PanicFreezeOpenbao(f.OpenBao)
		out.Openbao = &o
		if f.OpenBaoError != "" {
			s.Log.Error("full freeze: sealing OpenBao failed", "error", f.OpenBaoError)
			out.OpenbaoError = &f.OpenBaoError
		}
	}
	return apigen.FreezeInstallation201JSONResponse(out), nil
}

// ListInstallationFreezes implements GET /panic/freezes.
func (s *Server) ListInstallationFreezes(ctx context.Context, _ apigen.ListInstallationFreezesRequestObject) (apigen.ListInstallationFreezesResponseObject, error) {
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
	list, err := s.Panic.InstallationHistory(ctx, 100)
	if err != nil {
		return nil, err
	}
	out := apigen.PanicFreezeList{Items: make([]apigen.PanicFreeze, 0, len(list))}
	for _, f := range list {
		out.Items = append(out.Items, toAPIFreeze(f))
	}
	return apigen.ListInstallationFreezes200JSONResponse(out), nil
}

// GetPanicQuorum implements GET /panic/quorum.
func (s *Server) GetPanicQuorum(ctx context.Context, _ apigen.GetPanicQuorumRequestObject) (apigen.GetPanicQuorumResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	q, err := s.Panic.Quorum(ctx)
	if err != nil {
		return nil, err
	}
	install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return nil, err
	}
	if !install.Has(authz.InstallPanicRead) && !q.IsHolder(p.User.ID) {
		return panicForbidden, nil
	}
	return apigen.GetPanicQuorum200JSONResponse(toAPIQuorum(q)), nil
}

// SetPanicQuorum implements PUT /panic/quorum.
func (s *Server) SetPanicQuorum(ctx context.Context, req apigen.SetPanicQuorumRequestObject) (apigen.SetPanicQuorumResponseObject, error) {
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
	code := req.Body.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	applied, err := s.Panic.Configure(ctx, req.Body.HolderIds, req.Body.Threshold, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	q, err := s.Panic.Quorum(ctx)
	if err != nil {
		return nil, err
	}
	s.Log.Info("panic quorum changed", "applied", applied, "threshold", req.Body.Threshold, "holders", len(req.Body.HolderIds), "by", p.User.ID)
	return apigen.SetPanicQuorum200JSONResponse(apigen.PanicQuorumChange{Applied: applied, Quorum: toAPIQuorum(q)}), nil
}

// GeneratePanicKey implements POST /panic/quorum/key.
func (s *Server) GeneratePanicKey(ctx context.Context, req apigen.GeneratePanicKeyRequestObject) (apigen.GeneratePanicKeyResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	code := req.Body.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	key, err := s.Panic.GenerateKey(ctx, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	return apigen.GeneratePanicKey201JSONResponse{Body: apigen.PanicKey{Key: key},
		Headers: apigen.GeneratePanicKey201ResponseHeaders{CacheControl: &noStore}}, nil
}

// PresentPanicKey implements POST /panic/presentations.
func (s *Server) PresentPanicKey(ctx context.Context, req apigen.PresentPanicKeyRequestObject) (apigen.PresentPanicKeyResponseObject, error) {
	p, ok := s.panicCaller(ctx)
	if !ok {
		return panicUnavailable, nil
	}
	reason := ""
	if req.Body.Reason != nil {
		reason = *req.Body.Reason
	}
	purpose := string(req.Body.Purpose)
	if purpose == panicmode.PurposeLift && !panicmode.ValidReason(reason) {
		return panicReason, nil
	}
	code := req.Body.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	progress, err := s.Panic.Present(ctx, purpose, req.Body.Key, reason, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		if errors.Is(err, panicmode.ErrInvalidKey) {
			s.Log.Warn("panic key refused", "user_id", p.User.ID, "purpose", purpose)
		}
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	if progress.Done {
		s.Log.Warn("panic quorum reached", "purpose", purpose, "by", p.User.ID)
	}
	return apigen.PresentPanicKey200JSONResponse(*toAPIProgress(&progress)), nil
}

// ListFreezes implements GET /orgs/{orgId}/freezes.
func (s *Server) ListFreezes(ctx context.Context, req apigen.ListFreezesRequestObject) (apigen.ListFreezesResponseObject, error) {
	if s.Panic == nil {
		return panicUnavailable, nil
	}
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return panicNotFound, nil
	}
	if !c.inOrg.Has(authz.PanicFreeze) && !c.inOrg.Has(authz.PanicLift) && !c.may(authz.AuditRead, authz.InstallPanicRead) {
		return panicForbidden, nil
	}
	active := req.Params.Active != nil && *req.Params.Active
	list, err := s.Panic.List(ctx, req.OrgId, active, 200)
	if err != nil {
		return nil, err
	}
	out := apigen.PanicFreezeList{Items: make([]apigen.PanicFreeze, 0, len(list))}
	for _, f := range list {
		out.Items = append(out.Items, toAPIFreeze(f))
	}
	return apigen.ListFreezes200JSONResponse(out), nil
}

// CreateFreeze implements POST /orgs/{orgId}/freezes.
func (s *Server) CreateFreeze(ctx context.Context, req apigen.CreateFreezeRequestObject) (apigen.CreateFreezeResponseObject, error) {
	if s.Panic == nil {
		return panicUnavailable, nil
	}
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return panicNotFound, nil
	}
	if !c.may(authz.PanicFreeze, authz.InstallPanicFreeze) {
		return panicForbidden, nil
	}
	if !panicmode.ValidReason(req.Body.Reason) {
		return panicReason, nil
	}
	t := panicmode.Target{Scope: panicmode.Scope(req.Body.Scope)}
	if req.Body.UserId != nil {
		t.User = *req.Body.UserId
	}
	if req.Body.AssetId != nil {
		t.Asset = *req.Body.AssetId
	}
	p, _ := PrincipalFrom(ctx)
	proof, method, prob, err := s.secondFactor(ctx, p, req.Body.Code, false)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	f, err := s.Panic.FreezeOrg(ctx, req.OrgId, t, req.Body.Reason, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	s.Log.Warn("freeze (panic mode)", "org_id", req.OrgId, "freeze_id", f.ID, "scope", f.Scope, "by", p.User.ID,
		"connections", f.Terminated, "sessions", f.SessionsRevoked)
	f.CreatedByName = p.User.Username
	out := toAPIFreeze(f)
	out.ConnectionsTerminated, out.SessionsRevoked = &f.Terminated, &f.SessionsRevoked
	return apigen.CreateFreeze201JSONResponse(out), nil
}

// LiftFreeze implements POST /orgs/{orgId}/freezes/{freezeId}/lift.
func (s *Server) LiftFreeze(ctx context.Context, req apigen.LiftFreezeRequestObject) (apigen.LiftFreezeResponseObject, error) {
	if s.Panic == nil {
		return panicUnavailable, nil
	}
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return panicNotFound, nil
	}
	if !c.may(authz.PanicLift, authz.InstallOrgsWrite) {
		return panicForbidden, nil
	}
	if !panicmode.ValidReason(req.Body.Reason) {
		return panicReason, nil
	}
	p, _ := PrincipalFrom(ctx)
	code := req.Body.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return nil, err
	}
	if prob != nil {
		return *prob, nil
	}
	f, err := s.Panic.LiftOrg(ctx, req.OrgId, req.FreezeId, req.Body.Reason, actorOf(p, method), proof)
	if pp := panicError(err); pp != nil {
		return *pp, nil
	}
	if err != nil {
		return nil, err
	}
	s.Log.Warn("freeze lifted (panic mode)", "org_id", req.OrgId, "freeze_id", f.ID, "by", p.User.ID)
	return apigen.LiftFreeze200JSONResponse(toAPIFreeze(f)), nil
}
