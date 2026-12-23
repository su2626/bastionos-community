// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
)

// Security keys and passkeys (EP-IAM-10, ADR-0056).

func (p mfaProblem) VisitBeginSecurityKeySignInResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitFinishSecurityKeySignInResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitBeginSecurityKeyRegistrationResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitFinishSecurityKeyRegistrationResponse(w http.ResponseWriter) error {
	return p.write(w)
}
func (p mfaProblem) VisitDeleteMySecurityKeyResponse(w http.ResponseWriter) error { return p.write(w) }

var (
	errWebAuthnOff = mfaProblem(newProblem(http.StatusServiceUnavailable, "WEBAUTHN_OFF", "Security keys are not available",
		"They need the console's public address (BASTION_PUBLIC_URL), and are not offered through an access relay."))
	errNoKeys = mfaProblem(newProblem(http.StatusConflict, "NO_SECURITY_KEY", "No security key is registered",
		"Use a code of the authenticator app."))
	errNoCeremony = mfaProblem(newProblem(http.StatusConflict, "NO_CEREMONY", "No security key request in progress",
		"It may have expired; start again."))
	errTooManyKeys = mfaProblem(newProblem(http.StatusConflict, "TOO_MANY_KEYS", "Too many security keys",
		"Remove one first; ten at most."))
	errKeyExists  = mfaProblem(newProblem(http.StatusConflict, "SECURITY_KEY_EXISTS", "This security key is already registered", ""))
	errKeyRefused = mfaProblem(newProblem(http.StatusBadRequest, "KEY_REFUSED", "The security key's answer was refused",
		"Start again; the request was used up."))
	errNotComplete = mfaProblem(newProblem(http.StatusForbidden, "MFA_REQUIRED", "Second factor required",
		"Complete the second factor first (POST /auth/mfa/verify)."))
	errBadKeyName = mfaProblem(newProblem(http.StatusBadRequest, "INVALID_NAME", "Invalid name", "1 to 64 characters."))
)

// keyFailure turns a security key error into its problem; other errors go
// through codeFailure (a wrong TOTP code or a refused sign-in counts
// towards the lockout).
func (s *Server) keyFailure(ctx context.Context, p auth.Principal, err error) (mfaProblem, error) {
	switch {
	case errors.Is(err, mfa.ErrWebAuthnOff):
		return errWebAuthnOff, nil
	case errors.Is(err, mfa.ErrNoKeys):
		return errNoKeys, nil
	case errors.Is(err, mfa.ErrNoCeremony):
		return errNoCeremony, nil
	case errors.Is(err, mfa.ErrTooManyKeys):
		return errTooManyKeys, nil
	case errors.Is(err, mfa.ErrKeyExists):
		return errKeyExists, nil
	case errors.Is(err, mfa.ErrKeyRefused):
		return errKeyRefused, nil
	case errors.Is(err, mfa.ErrBadKeyName):
		return errBadKeyName, nil
	}
	return s.codeFailure(ctx, p, err)
}

// keyCaller is mfaCaller for the security key operations: they are off
// without a relying party, and through an access relay, whose address is
// not the console's.
func (s *Server) keyCaller(ctx context.Context) (auth.Principal, *mfaProblem, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return p, nil, err
	}
	if !s.MFA.WebAuthnAvailable() || p.Session.RelayID != nil {
		return p, &errWebAuthnOff, nil
	}
	return p, nil, nil
}

// registers reports whether the session of p may register a key: a
// complete one, or one that waits for a first key (ADR-0062). The
// registration operations are open to pending sessions for the latter.
func registers(p auth.Principal) bool {
	return p.MFA == auth.MFAComplete || p.MFA == auth.MFAEnrollKey
}

func options(b []byte) (apigen.WebAuthnOptions, error) {
	var o apigen.WebAuthnOptions
	return o, json.Unmarshal(b, &o.Options)
}

// BeginSecurityKeySignIn implements POST /auth/mfa/webauthn/begin.
func (s *Server) BeginSecurityKeySignIn(ctx context.Context, _ apigen.BeginSecurityKeySignInRequestObject) (apigen.BeginSecurityKeySignInResponseObject, error) {
	p, off, err := s.keyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if p.MFA != auth.MFAVerify {
		return errNotPending, nil
	}
	if off != nil {
		return *off, nil
	}
	attempt, ok := s.Auth.Attempt(clientFrom(ctx))
	if !ok {
		return errCodeAttempts, nil
	}
	b, err := s.MFA.BeginLogin(ctx, p.User, p.Session.ID)
	if errors.Is(err, mfa.ErrNotEnrolled) { // removed meanwhile
		return errNotPending, nil
	}
	if err != nil {
		return s.keyFailure(ctx, p, err)
	}
	o, err := options(b)
	if err != nil {
		return nil, err
	}
	s.Auth.Pending(attempt) // given back when the sign-in ends well
	return apigen.BeginSecurityKeySignIn200JSONResponse{Body: o,
		Headers: apigen.BeginSecurityKeySignIn200ResponseHeaders{CacheControl: &noStore}}, nil
}

// FinishSecurityKeySignIn implements POST /auth/mfa/webauthn/finish.
func (s *Server) FinishSecurityKeySignIn(ctx context.Context, req apigen.FinishSecurityKeySignInRequestObject) (apigen.FinishSecurityKeySignInResponseObject, error) {
	p, off, err := s.keyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if p.MFA != auth.MFAVerify {
		return errNotPending, nil
	}
	if off != nil {
		return *off, nil
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return errCodeAttempts, nil
	}
	response, err := json.Marshal(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	proof, err := s.MFA.PrepareLogin(ctx, p.User, p.Session.ID, response)
	if err == nil {
		var cookie string
		var next auth.Principal
		cookie, next, err = s.Auth.CompleteMFA(ctx, p, c, proof.Method, proof.Commit)
		if err == nil {
			s.Auth.Succeeded(attempt, 1) // with its challenge
			info, err := s.sessionInfo(ctx, next)
			if err != nil {
				return nil, err
			}
			set := sessionCookie(cookie, next.Session.ExpiresAt)
			return apigen.FinishSecurityKeySignIn200JSONResponse{Body: info,
				Headers: apigen.FinishSecurityKeySignIn200ResponseHeaders{CacheControl: &noStore, SetCookie: &set}}, nil
		}
	}
	return s.keyFailure(ctx, p, err)
}

// ListMySecurityKeys implements GET /me/mfa/webauthn.
func (s *Server) ListMySecurityKeys(ctx context.Context, _ apigen.ListMySecurityKeysRequestObject) (apigen.ListMySecurityKeysResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.MFA.Keys(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMySecurityKeys200JSONResponse{Items: make([]apigen.SecurityKey, len(keys))}
	for i, k := range keys {
		out.Items[i] = securityKey(k)
	}
	return out, nil
}

func securityKey(k mfa.Key) apigen.SecurityKey {
	return apigen.SecurityKey{Id: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
}

// BeginSecurityKeyRegistration implements POST /me/mfa/webauthn.
func (s *Server) BeginSecurityKeyRegistration(ctx context.Context, req apigen.BeginSecurityKeyRegistrationRequestObject) (apigen.BeginSecurityKeyRegistrationResponseObject, error) {
	p, off, err := s.keyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !registers(p) {
		return errNotComplete, nil
	}
	if off != nil {
		return *off, nil
	}
	release, held := s.beginCode(ctx, p)
	if held != nil {
		return *held, nil
	}
	defer release()
	if !s.Auth.AllowAttempt(clientFrom(ctx)) {
		return errCodeAttempts, nil
	}
	b, err := s.MFA.BeginRegistration(ctx, p.User, p.Session.ID, req.Body.Code)
	if err != nil {
		return s.keyFailure(ctx, p, err)
	}
	s.Auth.CodeAccepted(p)
	o, err := options(b)
	if err != nil {
		return nil, err
	}
	return apigen.BeginSecurityKeyRegistration200JSONResponse{Body: o,
		Headers: apigen.BeginSecurityKeyRegistration200ResponseHeaders{CacheControl: &noStore}}, nil
}

// FinishSecurityKeyRegistration implements POST /me/mfa/webauthn/finish.
func (s *Server) FinishSecurityKeyRegistration(ctx context.Context, req apigen.FinishSecurityKeyRegistrationRequestObject) (apigen.FinishSecurityKeyRegistrationResponseObject, error) {
	p, off, err := s.keyCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !registers(p) {
		return errNotComplete, nil
	}
	if off != nil {
		return *off, nil
	}
	response, err := json.Marshal(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	k, err := s.MFA.FinishRegistration(ctx, p.User, p.Session.ID, req.Body.Name, response)
	if err != nil {
		return s.keyFailure(ctx, p, err)
	}
	return apigen.FinishSecurityKeyRegistration201JSONResponse(securityKey(k)), nil
}

// DeleteMySecurityKey implements DELETE /me/mfa/webauthn/{keyId}.
func (s *Server) DeleteMySecurityKey(ctx context.Context, req apigen.DeleteMySecurityKeyRequestObject) (apigen.DeleteMySecurityKeyResponseObject, error) {
	p, err := s.mfaCaller(ctx)
	if err != nil {
		return nil, err
	}
	required, err := s.Auth.KeyRequired(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	found, err := s.MFA.RemoveKey(ctx, p.User.ID, req.KeyId, required)
	if errors.Is(err, mfa.ErrLastKey) {
		return errKeyMandatory, nil
	}
	if err != nil {
		return nil, err
	}
	if !found {
		return mfaProblem(errNotFound), nil
	}
	return apigen.DeleteMySecurityKey204Response{}, nil
}
