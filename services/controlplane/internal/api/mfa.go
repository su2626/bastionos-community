// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
)

// mfaProblem answers any of the second-factor operations with a problem.
// Each status it is built with is one the operation declares.
type mfaProblem apigen.Problem

func (p mfaProblem) write(w http.ResponseWriter) error {
	WriteProblem(w, apigen.Problem(p))
	return nil
}

func (p mfaProblem) VisitVerifySecondFactorResponse(w http.ResponseWriter) error  { return p.write(w) }
func (p mfaProblem) VisitBeginTOTPEnrollmentResponse(w http.ResponseWriter) error { return p.write(w) }
func (p mfaProblem) VisitConfirmTOTPEnrollmentResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitDisableMyTOTPResponse(w http.ResponseWriter) error { return p.write(w) }
func (p mfaProblem) VisitRegenerateMyRecoveryCodesResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitResetUserMFAResponse(w http.ResponseWriter) error { return p.write(w) }

var (
	errMFAUnavailable = mfaProblem(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Second factor unavailable",
		"OpenBao or the RADIUS servers cannot be reached; retry later, or use the break-glass command."))
	errSeedUnreadable = mfaProblem(newProblem(http.StatusConflict, "MFA_SEED_UNREADABLE", "The authenticator app can no longer be verified",
		"The key that protected its secret was replaced. An administrator must reset this second factor (controlplane admin reset-mfa --username NAME); then set it up again."))
	errInvalidCode  = mfaProblem(newProblem(http.StatusUnauthorized, "INVALID_CODE", "Invalid code", ""))
	errCodeAttempts = mfaProblem(newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", "Retry in a minute."))
	errNotPending   = mfaProblem(newProblem(http.StatusConflict, "MFA_NOT_PENDING", "No second factor is pending", ""))
	errEnrolled     = mfaProblem(newProblem(http.StatusConflict, "MFA_ALREADY_ENROLLED", "An authenticator app is already set up",
		"Remove it first."))
	errNotEnrolling = mfaProblem(newProblem(http.StatusConflict, "MFA_NOT_ENROLLING", "No enrolment in progress", ""))
	errNotEnrolled  = mfaProblem(newProblem(http.StatusConflict, "MFA_NOT_ENROLLED", "No authenticator app is set up", ""))
	errKeyRequired  = mfaProblem(newProblem(http.StatusForbidden, "SECURITY_KEY_REQUIRED", "Security key required",
		"Administrators sign in to the console with a security key, not with a code of the authenticator app; a recovery code works if the keys are lost. Not possible through an access relay."))
	errKeyMandatory = mfaProblem(newProblem(http.StatusConflict, "SECURITY_KEY_REQUIRED", "Administrators must keep a security key",
		"Register another key before removing this one."))
	errMFAMandatory = mfaProblem(newProblem(http.StatusConflict, "MFA_REQUIRED", "A second factor is required",
		"An installation administrator can reset it instead."))
	errSessionEnded = mfaProblem(newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Not authenticated",
		"The session ended; sign in again."))
)

// beginCode is auth.Service.BeginCode, with the answer when the user's codes
// are held after too many wrong ones.
func (s *Server) beginCode(ctx context.Context, p auth.Principal) (release func(), held *mfaProblem) {
	release, err := s.Auth.BeginCode(p, clientFrom(ctx))
	if err != nil {
		problem := errCodeAttempts
		var w *auth.WaitError
		if errors.As(err, &w) {
			problem = mfaProblem(newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", retryIn(w.Wait)))
		}
		return nil, &problem
	}
	return release, nil
}

func (s *Server) mfaCaller(ctx context.Context) (auth.Principal, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return p, errors.New("no principal on an authenticated operation")
	}
	if s.MFA == nil || s.Auth == nil {
		return p, errors.New("second factor not configured")
	}
	return p, nil
}

// codeFailure turns the error of checking a code into its problem. A wrong
// code is counted and slows the next answer down (and the per-address attempt
// limit was already applied); other errors are the server's.
func (s *Server) codeFailure(ctx context.Context, p auth.Principal, err error) (mfaProblem, error) {
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		if err := s.Auth.SecondFactorFailed(ctx, p, clientFrom(ctx)); err != nil {
			return mfaProblem{}, err
		}
		return errInvalidCode, nil
	case errors.Is(err, mfa.ErrUnavailable):
		s.Log.Warn("second factor unavailable", "error", err.Error())
		return errMFAUnavailable, nil
	case errors.Is(err, mfa.ErrSeedUnreadable), errors.Is(err, mfa.ErrSealedForAnother):
		// Not a wrong code, and retrying does not help: say what does.
		s.Log.Warn("second factor unreadable: its seed no longer opens, reset it", "user_id", p.User.ID.String(), "error", err.Error())
		return errSeedUnreadable, nil
	case errors.Is(err, mfa.ErrNotEnrolled):
		return errNotEnrolled, nil
	case errors.Is(err, mfa.ErrNotEnrolling):
		return errNotEnrolling, nil
	case errors.Is(err, mfa.ErrAlreadyEnrolled):
		return errEnrolled, nil
	case errors.Is(err, auth.ErrSessionEnded):
		return errSessionEnded, nil
	}
	return mfaProblem{}, err
}

// codeRefusedForKey reports whether the sign-in of p with a code (method,
// of a mfa.Proof) is refused because p must use a security key: a code of
// the app when p has a key, and any code through an access relay, where
// no key can be used or registered. A recovery code stays the way back in
// for someone who lost their keys.
func (s *Server) codeRefusedForKey(ctx context.Context, p auth.Principal, method string) (bool, error) {
	required, err := s.Auth.KeyRequired(ctx, p.User.ID)
	if err != nil || !required {
		return false, err
	}
	if p.Session.RelayID != nil {
		return true, nil
	}
	if method != auth.FactorTOTP && method != auth.FactorRADIUS {
		return false, nil
	}
	keys, err := s.MFA.Keys(ctx, p.User.ID)
	return len(keys) > 0, err
}

// VerifySecondFactor implements POST /auth/mfa/verify.
func (s *Server) VerifySecondFactor(ctx context.Context, req apigen.VerifySecondFactorRequestObject) (apigen.VerifySecondFactorResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	if p.MFA != auth.MFAVerify {
		return errNotPending, nil
	}
	release, held := s.beginCode(ctx, p)
	if held != nil {
		return *held, nil
	}
	defer release()
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return errCodeAttempts, nil
	}
	proof, err := s.MFA.PrepareCode(ctx, p.User, req.Body.Code, true)
	if err == nil {
		// An administrator who must use a security key and has one does
		// not sign in with a code of the app (ADR-0062). The code is not
		// used up.
		refused, kerr := s.codeRefusedForKey(ctx, p, proof.Method)
		if kerr != nil {
			return nil, kerr
		}
		if refused {
			return errKeyRequired, nil
		}
	}
	if err == nil {
		// p stays the caller: a failure below is counted against them.
		var cookie string
		var next auth.Principal
		cookie, next, err = s.Auth.CompleteMFA(ctx, p, c, proof.Method, proof.Commit)
		if err == nil {
			s.Auth.Succeeded(attempt, 0)
			info, err := s.sessionInfo(ctx, next)
			if err != nil {
				return nil, err
			}
			set := sessionCookie(cookie, next.Session.ExpiresAt)
			return apigen.VerifySecondFactor200JSONResponse{Body: info,
				Headers: apigen.VerifySecondFactor200ResponseHeaders{CacheControl: &noStore, SetCookie: &set}}, nil
		}
	}
	if errors.Is(err, mfa.ErrNotEnrolled) { // removed meanwhile
		return errNotPending, nil
	}
	return s.codeFailure(ctx, p, err)
}

// GetMyMFA implements GET /me/mfa.
func (s *Server) GetMyMFA(ctx context.Context, _ apigen.GetMyMFARequestObject) (apigen.GetMyMFAResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.MFA.Status(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	required, err := s.Auth.MFARequired(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	keys, err := s.MFA.Keys(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	keyRequired, err := s.Auth.KeyRequired(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	remote, err := s.MFA.RemoteActive(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.GetMyMFA200JSONResponse{Totp: st.TOTP, ConfirmedAt: st.ConfirmedAt, Radius: remote,
		RecoveryCodesLeft: st.RecoveryCodesLeft, Required: required, SecurityKeys: len(keys),
		SecurityKeyRequired: keyRequired,
		WebauthnAvailable:   s.MFA.WebAuthnAvailable() && p.Session.RelayID == nil}, nil
}

// BeginTOTPEnrollment implements POST /me/mfa/totp.
func (s *Server) BeginTOTPEnrollment(ctx context.Context, _ apigen.BeginTOTPEnrollmentRequestObject) (apigen.BeginTOTPEnrollmentResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	if p.MFA == auth.MFAVerify { // the code comes first
		return errEnrolled, nil
	}
	e, err := s.MFA.Begin(ctx, p.User)
	switch {
	case errors.Is(err, mfa.ErrAlreadyEnrolled):
		return errEnrolled, nil
	case errors.Is(err, mfa.ErrUnavailable):
		s.Log.Warn("second factor unavailable", "error", err.Error())
		return errMFAUnavailable, nil
	case err != nil:
		return nil, err
	}
	return apigen.BeginTOTPEnrollment201JSONResponse{
		Body:    apigen.TOTPEnrollment{Secret: e.Secret, OtpauthUri: e.URI, QrPng: e.QRCode},
		Headers: apigen.BeginTOTPEnrollment201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// ConfirmTOTPEnrollment implements POST /me/mfa/totp/confirm. The session
// is replaced by one whose second factor is checked, whatever its state:
// a session opened without a code would otherwise turn partial now that
// the user has a TOTP.
func (s *Server) ConfirmTOTPEnrollment(ctx context.Context, req apigen.ConfirmTOTPEnrollmentRequestObject) (apigen.ConfirmTOTPEnrollmentResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	if p.MFA == auth.MFAVerify {
		return errEnrolled, nil
	}
	c := clientFrom(ctx)
	if !s.Auth.AllowAttempt(c) {
		return errCodeAttempts, nil
	}
	proof, codes, err := s.MFA.PrepareConfirm(ctx, p.User.ID, req.Body.Code)
	if err == nil {
		var cookie string
		var next auth.Principal
		cookie, next, err = s.Auth.CompleteMFA(ctx, p, c, proof.Method, proof.Commit)
		if err == nil {
			info, err := s.sessionInfo(ctx, next)
			if err != nil {
				return nil, err
			}
			set := sessionCookie(cookie, next.Session.ExpiresAt)
			return apigen.ConfirmTOTPEnrollment200JSONResponse{
				Body:    apigen.TOTPConfirmation{RecoveryCodes: codes, Session: info},
				Headers: apigen.ConfirmTOTPEnrollment200ResponseHeaders{CacheControl: &noStore, SetCookie: &set},
			}, nil
		}
	}
	if errors.Is(err, mfa.ErrInvalidCode) {
		// A typo while setting the app up is not an attack on the account:
		// only the per-address limit applies.
		return errInvalidCode, nil
	}
	return s.codeFailure(ctx, p, err)
}

// DisableMyTOTP implements POST /me/mfa/totp/disable.
func (s *Server) DisableMyTOTP(ctx context.Context, req apigen.DisableMyTOTPRequestObject) (apigen.DisableMyTOTPResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	required, err := s.Auth.MFARequired(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	if required {
		return errMFAMandatory, nil
	}
	release, held := s.beginCode(ctx, p)
	if held != nil {
		return *held, nil
	}
	defer release()
	if !s.Auth.AllowAttempt(clientFrom(ctx)) {
		return errCodeAttempts, nil
	}
	if err := s.MFA.Disable(ctx, p.User.ID, req.Body.Code); err != nil {
		return s.codeFailure(ctx, p, err)
	}
	s.Auth.CodeAccepted(p)
	return apigen.DisableMyTOTP204Response{}, nil
}

// RegenerateMyRecoveryCodes implements POST /me/mfa/recovery-codes.
func (s *Server) RegenerateMyRecoveryCodes(ctx context.Context, req apigen.RegenerateMyRecoveryCodesRequestObject) (apigen.RegenerateMyRecoveryCodesResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	release, held := s.beginCode(ctx, p)
	if held != nil {
		return *held, nil
	}
	defer release()
	if !s.Auth.AllowAttempt(clientFrom(ctx)) {
		return errCodeAttempts, nil
	}
	codes, err := s.MFA.RegenerateCodes(ctx, p.User.ID, req.Body.Code)
	if err != nil {
		return s.codeFailure(ctx, p, err)
	}
	s.Auth.CodeAccepted(p)
	return apigen.RegenerateMyRecoveryCodes200JSONResponse{Body: apigen.RecoveryCodes{RecoveryCodes: codes},
		Headers: apigen.RegenerateMyRecoveryCodes200ResponseHeaders{CacheControl: &noStore}}, nil
}

// ResetUserMFA implements DELETE /users/{userId}/mfa.
func (s *Server) ResetUserMFA(ctx context.Context, req apigen.ResetUserMFARequestObject) (apigen.ResetUserMFAResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if s.MFA == nil {
		return nil, errors.New("second factor not configured")
	}
	if !c.installer.Has(authz.InstallUsersWrite) {
		return mfaProblem(errForbidden), nil
	}
	had, err := s.MFA.Reset(ctx, req.UserId)
	if err != nil {
		return nil, err
	}
	if !had {
		return mfaProblem(errNotFound), nil
	}
	return apigen.ResetUserMFA204Response{}, nil
}
