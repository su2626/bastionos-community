// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Authenticator is the session service (auth.Service).
type Authenticator interface {
	Login(ctx context.Context, username, password string, c auth.Client) (string, auth.Principal, error)
	Authenticate(ctx context.Context, cookie string) (auth.Principal, error)
	Logout(ctx context.Context, sess auth.Session) error
	CompleteMFA(ctx context.Context, p auth.Principal, c auth.Client, method string,
		proof func(ctx context.Context, tx pgx.Tx) error) (string, auth.Principal, error)
	BeginCode(p auth.Principal, c auth.Client) (release func(), err error)
	CodeAccepted(p auth.Principal)
	SecondFactorFailed(ctx context.Context, p auth.Principal, c auth.Client) error
	AllowAttempt(c auth.Client) bool
	Attempt(c auth.Client) (auth.Attempt, bool)
	Pending(a auth.Attempt)
	Succeeded(a auth.Attempt, steps int)
	MFARequired(ctx context.Context, user uuid.UUID) (bool, error)
	// KeyRequired reports whether user must use a security key in the
	// console (ADR-0062).
	KeyRequired(ctx context.Context, user uuid.UUID) (bool, error)
	SetPassword(ctx context.Context, user iam.User, password string) error
	OpenExternal(ctx context.Context, user iam.User, method string, delegated bool, extra map[string]any, c auth.Client) (string, auth.Principal, error)
	Refused(ctx context.Context, method, reason string, user *iam.User, display string, extra map[string]any, c auth.Client) error
}

// Directory resolves what a session shows about the user (iam.Store).
type Directory interface {
	UserOrganizations(ctx context.Context, user uuid.UUID) ([]uuid.UUID, error)
	GetOrganization(ctx context.Context, id uuid.UUID) (iam.Organization, error)
	GetPreferences(ctx context.Context, user uuid.UUID) (iam.Preferences, error)
}

type ctxKey int

const (
	principalKey ctxKey = iota
	clientKey
	ssoBindingKey
	relayKey
)

// ssoBindingFrom returns the single sign-on binding cookie of the request.
func ssoBindingFrom(ctx context.Context) string {
	v, _ := ctx.Value(ssoBindingKey).(string)
	return v
}

// PrincipalFrom returns the authenticated caller of a request, if any.
func PrincipalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalKey).(auth.Principal)
	return p, ok
}

func clientFrom(ctx context.Context) auth.Client {
	c, _ := ctx.Value(clientKey).(auth.Client)
	return c
}

// clientAddress returns the address of the client: the connection's peer,
// or, when the peer is a trusted proxy, the right-most X-Forwarded-For
// entry that is not a trusted proxy. Untrusted peers cannot spoof it.
func clientAddress(r *http.Request, trusted []netip.Prefix) string {
	return clientAddressFrom(r, func(a netip.Addr) bool { return inPrefixes(a, trusted) })
}

// clientAddress is clientAddress with the server's trusted proxies: its
// ranges and the current addresses of its named proxies.
func (s *Server) clientAddress(r *http.Request) string {
	return clientAddressFrom(r, func(a netip.Addr) bool {
		return inPrefixes(a, s.TrustedProxies) || s.TrustedProxyHosts.Contains(a)
	})
}

func inPrefixes(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func clientAddressFrom(r *http.Request, isTrusted func(netip.Addr) bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if !isTrusted(addr) {
		return addr.Unmap().String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if addr = hop; !isTrusted(hop) {
			break
		}
	}
	return addr.Unmap().String()
}

// requiresSession reports whether the operation needs an authenticated
// caller: an empty `security` list means public. The session cookie
// or an API token (ADR-0141) satisfies it.
func requiresSession(op *openapi3.Operation, spec *openapi3.T) bool {
	sec := op.Security
	if sec == nil {
		sec = &spec.Security
	}
	return len(*sec) > 0
}

// mfaStep reports whether the operation stays open to a session whose
// second factor is pending (x-bastionos-mfa-step): reading the session,
// logging out, and checking or enrolling the second factor (ADR-0022).
func mfaStep(op *openapi3.Operation) bool {
	v, _ := op.Extensions["x-bastionos-mfa-step"].(bool)
	return v
}

// approvalStep reports whether an operation is open to a session a
// sign-in rule holds for a reviewer (x-bastionos-approval-step, ADR-0137):
// reading the session and its review, logging out.
func approvalStep(op *openapi3.Operation) bool {
	v, _ := op.Extensions["x-bastionos-approval-step"].(bool)
	return v
}

// keyStep reports whether an operation is open to a session that waits
// for its user's first security key (x-bastionos-key-step, ADR-0062).
func keyStep(op *openapi3.Operation) bool {
	v, _ := op.Extensions["x-bastionos-key-step"].(bool)
	return v
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// authenticate resolves the session cookie and enforces the operation's
// security requirement and the CSRF token. It reports whether the request
// may continue; otherwise it has written the problem.
//
// A session whose second factor is pending (verify, enroll or enroll_key)
// reaches only the operations marked x-bastionos-mfa-step, and for
// enroll_key those marked x-bastionos-key-step; anything else answers
// 403 MFA_REQUIRED (SECURITY_KEY_REQUIRED for enroll_key).
//
// A session a sign-in rule holds for a reviewer (approval, ADR-0137)
// reaches only the operations marked x-bastionos-approval-step; anything
// else answers 403 SIGN_IN_APPROVAL_REQUIRED.
//
// A request with an Authorization: Bearer header is authenticated by its
// API token alone (ADR-0141), cookie or not: no CSRF token is needed, as
// browsers never send the header on their own.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, op *openapi3.Operation, required, mfaStep, keyStep, approvalStep bool) (*http.Request, bool) {
	client := auth.Client{
		Address:   s.clientAddress(r),
		UserAgent: r.UserAgent(),
	}
	rs, through := relayFrom(r.Context())
	if through {
		client.Relay = rs.ID
	}
	ctx := context.WithValue(r.Context(), clientKey, client)
	if secret, ok := bearer(r); ok && required {
		return s.authenticateToken(w, r.WithContext(ctx), secret, op)
	}
	if c, err := r.Cookie(ssoCookie); err == nil {
		ctx = context.WithValue(ctx, ssoBindingKey, c.Value)
	}
	if c, err := r.Cookie(auth.CookieName); err == nil && s.Auth != nil {
		var p auth.Principal
		var err error
		if through {
			// Only a session opened through this relay, while its user
			// may still work through it (relayRequest has checked that
			// the Authenticator is a RelayAuthenticator).
			p, err = s.relayPrincipal(ctx, s.Auth.(RelayAuthenticator), c.Value, rs)
		} else {
			p, err = s.Auth.Authenticate(ctx, c.Value)
		}
		switch {
		case err == nil:
			ctx = context.WithValue(ctx, principalKey, p)
			ctx = audit.WithActor(ctx, audit.UserActor(p.User.ID, p.User.Username))
		case !errors.Is(err, auth.ErrUnauthenticated):
			s.Log.Error("session lookup failed", "error", err.Error())
			WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
			return r, false
		}
	}
	r = r.WithContext(ctx)
	if !required {
		return r, true
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		WriteProblem(w, newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Not authenticated", ""))
		return r, false
	}
	if !safeMethod(r.Method) && subtle.ConstantTimeCompare([]byte(r.Header.Get(auth.CSRFHeader)), []byte(p.Session.CSRFToken)) != 1 {
		WriteProblem(w, newProblem(http.StatusForbidden, "CSRF_FAILED", "Missing or invalid CSRF token",
			"Send the session's CSRF token in the "+auth.CSRFHeader+" header."))
		return r, false
	}
	if p.MFA == auth.MFAApproval {
		if approvalStep {
			return r, true
		}
		WriteProblem(w, newProblem(http.StatusForbidden, "SIGN_IN_APPROVAL_REQUIRED", "Sign-in waiting for a reviewer",
			"A reviewer must confirm this sign-in first (GET /auth/sign-in-review)."))
		return r, false
	}
	if p.MFA != auth.MFAComplete && !mfaStep && (!keyStep || p.MFA != auth.MFAEnrollKey) {
		detail := "Complete the second factor first (POST /auth/mfa/verify)."
		code := "MFA_REQUIRED"
		switch p.MFA {
		case auth.MFAEnroll:
			detail = "Set up an authenticator app first (POST /me/mfa/totp)."
		case auth.MFAEnrollKey:
			code, detail = "SECURITY_KEY_REQUIRED", "Administrators must register a security key first (POST /me/mfa/webauthn)."
		}
		p := newProblem(http.StatusForbidden, code, "Second factor required", detail)
		WriteProblem(w, p)
		return r, false
	}
	return r, true
}

func sessionCookie(value string, expires time.Time) string {
	c := &http.Cookie{
		Name: auth.CookieName, Value: value, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	return c.String()
}

func (s *Server) sessionInfo(ctx context.Context, p auth.Principal) (apigen.SessionInfo, error) {
	info := apigen.SessionInfo{
		MfaState:      apigen.SessionInfoMfaState(p.MFA),
		CsrfToken:     p.Session.CSRFToken,
		ExpiresAt:     p.Session.ExpiresAt,
		IdleExpiresAt: p.Session.IdleExpiresAt,
		Organizations: []apigen.Organization{},
		User: apigen.User{
			Id: p.User.ID, Username: p.User.Username, DisplayName: p.User.DisplayName,
			Status: apigen.OrganizationStatus(p.User.Status), CreatedAt: p.User.CreatedAt, UpdatedAt: p.User.UpdatedAt,
		},
	}
	if p.User.Email != "" {
		info.User.Email = &p.User.Email
	}
	prefs, err := s.Directory.GetPreferences(ctx, p.User.ID)
	if err != nil {
		return info, err
	}
	info.Preferences = toAPIPreferences(prefs)
	ids, err := s.Directory.UserOrganizations(ctx, p.User.ID)
	if err != nil {
		return info, err
	}
	// Through a relay, the session sees the relay's organization only.
	for _, id := range relayOrgs(ctx, ids) {
		o, err := s.Directory.GetOrganization(ctx, id)
		if errors.Is(err, iam.ErrNotFound) {
			continue
		} else if err != nil {
			return info, err
		}
		info.Organizations = append(info.Organizations, toAPIOrg(o))
	}
	missing, err := s.adminWithoutMFA(ctx, p)
	if err != nil {
		return info, err
	}
	if missing {
		info.AdminWithoutMfa = &missing
	}
	return info, nil
}

// adminWithoutMFA reports whether p holds an administrative role without a
// confirmed authenticator app: possible only while administrators are not
// required to enrol (BASTION_MFA_REQUIRE_ADMINS=false) or when no seed
// sealer is configured. The console shows a warning banner.
func (s *Server) adminWithoutMFA(ctx context.Context, p auth.Principal) (bool, error) {
	if p.MFA != auth.MFAComplete || s.Authz == nil {
		return false, nil
	}
	admin, err := s.Authz.HoldsAnyRole(ctx, p.User.ID)
	if err != nil || !admin {
		return false, err
	}
	if s.MFA == nil {
		return true, nil
	}
	st, err := s.MFA.Status(ctx, p.User.ID)
	if err != nil {
		return false, err
	}
	return !st.TOTP, nil
}

var noStore = "no-store"

// loginWaitResponse is the 429 of a username held after its failures: the
// wait goes in Retry-After (seconds, rounded up) and in the detail, since
// it can run to BASTION_LOGIN_BLOCK_MAX and not just a minute.
type loginWaitResponse struct {
	apigen.Login429ApplicationProblemPlusJSONResponse
	seconds int
}

func loginWait(d time.Duration) loginWaitResponse {
	sec := int((d + time.Second - 1) / time.Second)
	if sec < 1 {
		sec = 1
	}
	return loginWaitResponse{
		Login429ApplicationProblemPlusJSONResponse: apigen.Login429ApplicationProblemPlusJSONResponse{TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(
			newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", retryIn(d)))},
		seconds: sec,
	}
}

// retryIn says a wait in minutes, rounded up.
func retryIn(d time.Duration) string {
	if m := int((d + time.Minute - 1) / time.Minute); m > 1 {
		return fmt.Sprintf("Retry in %d minutes.", m)
	}
	return "Retry in a minute."
}

func (r loginWaitResponse) VisitLoginResponse(w http.ResponseWriter) error {
	w.Header().Set("Retry-After", strconv.Itoa(r.seconds))
	return r.Login429ApplicationProblemPlusJSONResponse.VisitLoginResponse(w)
}

// Login implements POST /auth/login.
func (s *Server) Login(ctx context.Context, req apigen.LoginRequestObject) (apigen.LoginResponseObject, error) {
	if s.Auth == nil {
		return apigen.Login503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: apigen.UnavailableApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Authentication unavailable", "No database is configured."))}, nil
	}
	var password string
	if req.Body.Password != nil { // required by the contract, checked by the validator
		password = *req.Body.Password
	}
	cookie, p, err := s.Auth.Login(ctx, req.Body.Username, password, clientFrom(ctx))
	switch {
	case errors.Is(err, auth.ErrPasswordExpired):
		return apigen.Login401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: apigen.UnauthorizedApplicationProblemPlusJSONResponse(
			newProblem(http.StatusUnauthorized, "PASSWORD_EXPIRED", "Password to be changed", "Change your password in your organization's directory, then sign in again."))}, nil
	case errors.Is(err, auth.ErrInvalidCredentials):
		return apigen.Login401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: apigen.UnauthorizedApplicationProblemPlusJSONResponse(
			newProblem(http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid credentials", ""))}, nil
	case errors.Is(err, auth.ErrRateLimited):
		var w *auth.WaitError
		if errors.As(err, &w) {
			return loginWait(w.Wait), nil
		}
		return apigen.Login429ApplicationProblemPlusJSONResponse{TooManyRequestsApplicationProblemPlusJSONResponse: apigen.TooManyRequestsApplicationProblemPlusJSONResponse(
			newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", "Retry in a minute."))}, nil
	case errors.Is(err, auth.ErrBusy):
		return apigen.Login503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: apigen.UnavailableApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", "Retry in a few seconds."))}, nil
	case err != nil:
		return nil, err
	}
	info, err := s.sessionInfo(ctx, p)
	if err != nil {
		return nil, err
	}
	set := sessionCookie(cookie, p.Session.ExpiresAt)
	return apigen.Login200JSONResponse{Body: info, Headers: apigen.Login200ResponseHeaders{CacheControl: &noStore, SetCookie: &set}}, nil
}

// Logout implements POST /auth/logout.
func (s *Server) Logout(ctx context.Context, _ apigen.LogoutRequestObject) (apigen.LogoutResponseObject, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok { // the security requirement guarantees it
		return nil, errors.New("logout without principal")
	}
	if err := s.Auth.Logout(ctx, p.Session); err != nil {
		return nil, err
	}
	clear := sessionCookie("", time.Time{})
	// The browser drops what it cached of the console (ASVS 14.3.1). Not
	// "storage": the console keeps the language and other choices there,
	// and removes its recent assets and accounts itself.
	site := `"cache"`
	return apigen.Logout204Response{Headers: apigen.Logout204ResponseHeaders{SetCookie: &clear, ClearSiteData: &site}}, nil
}

// GetSession implements GET /auth/session.
func (s *Server) GetSession(ctx context.Context, _ apigen.GetSessionRequestObject) (apigen.GetSessionResponseObject, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("session without principal")
	}
	info, err := s.sessionInfo(ctx, p)
	if err != nil {
		return nil, err
	}
	return apigen.GetSession200JSONResponse{Body: info, Headers: apigen.GetSession200ResponseHeaders{CacheControl: &noStore}}, nil
}
