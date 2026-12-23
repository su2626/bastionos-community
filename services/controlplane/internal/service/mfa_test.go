// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// fakeTransit stands in for OpenBao Transit; down makes it unreachable.
type fakeTransit struct{ down bool }

func (f *fakeTransit) Encrypt(_ context.Context, pt []byte) (string, error) {
	if f.down {
		return "", errors.New("connection refused")
	}
	return "vault:v1:" + base64.StdEncoding.EncodeToString(pt), nil
}

func (f *fakeTransit) Decrypt(_ context.Context, ct string) ([]byte, error) {
	if f.down {
		return nil, errors.New("connection refused")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, "vault:v1:"))
	if err != nil {
		return nil, vault.ErrUndecryptable
	}
	return b, nil
}

// withMFA turns on second factors with administrators made to enrol, as
// Setup does when OpenBao is configured.
func withMFA(a *testAPI) *fakeTransit {
	seal := &fakeTransit{}
	a.srv.MFA = mfa.New(a.db, seal)
	a.auth.Admin = a.authz.HoldsAnyRole
	return seal
}

// step returns the code of secret for the 30-second step at now+n steps.
// stepBase anchors the steps of each secret at its first use: a test that
// crosses a period boundary still names the same codes (the server accepts
// one step either side), instead of step 0 silently becoming a new code.
var stepBase sync.Map

// step is the code of the n-th step after the first use of secret.
func step(t *testing.T, secret string, n int) string {
	t.Helper()
	base, _ := stepBase.LoadOrStore(secret, time.Now())
	c, err := totp.GenerateCodeCustom(secret, base.(time.Time).Add(time.Duration(n)*mfa.Period*time.Second),
		totp.ValidateOpts{Period: mfa.Period, Digits: mfa.Digits, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return v
}

type sessionBody struct {
	CSRF     string `json:"csrf_token"`
	MFAState string `json:"mfa_state"`
}

// rotate makes s the session set by rec.
func (s *session) rotate(t *testing.T, rec *httptest.ResponseRecorder, csrf string) {
	t.Helper()
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value == s.cookie.Value || csrf == "" || csrf == s.csrf {
		t.Fatalf("session not rotated: %v", rec.Header())
	}
	s.cookie, s.csrf = cookies[0], csrf
}

func (a *testAPI) loginState(t *testing.T, name, want string) *session {
	t.Helper()
	rec := a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"`+name+`","password":"password of `+name+`"}`, nil)
	expect(t, rec, http.StatusOK, "")
	if got := decode[sessionBody](t, rec).MFAState; got != want {
		t.Fatalf("login %s: mfa_state %q, want %q", name, got, want)
	}
	return &session{a: a, cookie: rec.Result().Cookies()[0], csrf: decode[sessionBody](t, rec).CSRF}
}

func TestAdministratorsEnrolAndSignInWithTOTP(t *testing.T) {
	a := newTestAPI(t)
	withMFA(a)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)

	// An administrator without a TOTP gets a session that can only enrol.
	root := a.loginState(t, "root", "enroll")
	expect(t, root.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "MFA_REQUIRED")
	expect(t, root.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusOK, "")
	rec := root.do(http.MethodGet, "/api/v1/me/mfa", "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["required"] != true || st["totp"] != false {
		t.Fatalf("status %v", st)
	}
	rec = root.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	enrol := decode[struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
		QR     []byte `json:"qr_png"`
	}](t, rec)
	if enrol.Secret == "" || !strings.HasPrefix(enrol.URI, "otpauth://totp/") || len(enrol.QR) == 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enrolment %s", rec.Body)
	}
	expect(t, root.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"abcdef"}`), http.StatusUnauthorized, "INVALID_CODE")

	// Confirming replaces the session by one whose second factor is checked.
	old := *root
	rec = root.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, enrol.Secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	conf := decode[struct {
		Codes   []string    `json:"recovery_codes"`
		Session sessionBody `json:"session"`
	}](t, rec)
	if len(conf.Codes) != mfa.RecoveryCodes || conf.Session.MFAState != "complete" {
		t.Fatalf("confirmation %s", rec.Body)
	}
	root.rotate(t, rec, conf.Session.CSRF)
	expect(t, old.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, root.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
	expect(t, root.do(http.MethodPost, "/api/v1/me/mfa/totp", ""), http.StatusConflict, "MFA_ALREADY_ENROLLED")
	// Administrators keep their second factor while enforcement is on.
	expect(t, root.do(http.MethodPost, "/api/v1/me/mfa/totp/disable", `{"code":"`+step(t, enrol.Secret, 1)+`"}`),
		http.StatusConflict, "MFA_REQUIRED")

	// Next sign-in: the password opens a partial session; the code
	// completes it. The code already used is refused.
	partial := a.loginState(t, "root", "verify")
	expect(t, partial.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "MFA_REQUIRED")
	expect(t, partial.do(http.MethodPost, "/api/v1/me/mfa/totp", ""), http.StatusConflict, "MFA_ALREADY_ENROLLED")
	expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, enrol.Secret, 0)+`"}`),
		http.StatusUnauthorized, "INVALID_CODE")
	rec = partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, enrol.Secret, 1)+`"}`)
	expect(t, rec, http.StatusOK, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("verify response cacheable")
	}
	full := *partial
	full.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	expect(t, full.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
	expect(t, partial.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, full.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"123456"}`), http.StatusConflict, "MFA_NOT_PENDING")

	// A recovery code works once.
	partial = a.loginState(t, "root", "verify")
	expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+strings.ToUpper(conf.Codes[0])+`"}`), http.StatusOK, "")
	partial = a.loginState(t, "root", "verify")
	expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+conf.Codes[0]+`"}`), http.StatusUnauthorized, "INVALID_CODE")
	rec = full.do(http.MethodGet, "/api/v1/me/mfa", "")
	if st := decode[map[string]any](t, rec); st["recovery_codes_left"] != float64(mfa.RecoveryCodes-1) || st["totp"] != true {
		t.Fatalf("status %v", st)
	}

	// Wrong codes never lock the account (recette of 2026-12-10): they are
	// counted and slowed down, and from the 15th on the next ones wait ten
	// minutes, the right one too, in this session or another.
	other := a.loginState(t, "root", "verify")
	for range 14 { // and the used recovery code above
		// Recovery-code shaped: refused when its use commits, which must
		// still count against the user.
		expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"aaaa-bbbb-cccc-dddd"}`), http.StatusUnauthorized, "INVALID_CODE")
	}
	var failed int
	if err := a.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT failed_attempts FROM local_credentials lc JOIN users u ON u.id = lc.user_id WHERE u.username = 'root'").Scan(&failed)
	}); err != nil || failed < 15 {
		t.Fatalf("wrong codes counted: %d, %v", failed, err)
	}
	for _, s := range []*session{partial, other} {
		expect(t, s.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+conf.Codes[1]+`"}`), http.StatusTooManyRequests, "RATE_LIMITED")
	}
	// Confirming an action from a full session waits with them.
	expect(t, full.do(http.MethodPost, "/api/v1/me/mfa/recovery-codes", `{"code":"000000"}`), http.StatusTooManyRequests, "RATE_LIMITED")
	// A right code forgets them.
	p, err := a.auth.Authenticate(t.Context(), full.cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	a.auth.CodeAccepted(p)
	expect(t, other.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+conf.Codes[1]+`"}`), http.StatusOK, "")
	expect(t, full.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
	expect(t, a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"root","password":"password of root"}`, nil), http.StatusOK, "")
}

func TestUsersManageTheirOwnTOTP(t *testing.T) {
	a := newTestAPI(t)
	seal := withMFA(a)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	bob := a.user(store.SystemOrgID, "bob", "")
	eveUser := a.user(store.SystemOrgID, "eve", "")

	// Without an administrative role, nothing is required while only
	// administrators must have a second factor
	// (BASTION_MFA_REQUIRE_USERS=false).
	a.auth.SetRequireUserMFA(false)
	s := a.loginState(t, "bob", "complete")
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/totp/disable", `{"code":"123456"}`), http.StatusConflict, "MFA_NOT_ENROLLED")
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"123456"}`), http.StatusConflict, "MFA_NOT_ENROLLING")
	seal.down = true
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/totp", ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	seal.down = false
	rec := s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	s.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)

	// Regenerating recovery codes and removing the TOTP take a current code.
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/recovery-codes", `{"code":"`+step(t, secret, 0)+`"}`), http.StatusUnauthorized, "INVALID_CODE")
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/recovery-codes", `{"code":"`+step(t, secret, 1)+`"}`)
	expect(t, rec, http.StatusOK, "")
	if n := len(decode[struct {
		Codes []string `json:"recovery_codes"`
	}](t, rec).Codes); n != mfa.RecoveryCodes {
		t.Fatalf("%d codes", n)
	}
	seal.down = true
	partial := a.loginState(t, "bob", "verify")
	expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, secret, 1)+`"}`), http.StatusServiceUnavailable, "UNAVAILABLE")
	seal.down = false
	// A seed whose key is gone (OpenBao replaced by an empty one): neither
	// a wrong code nor an outage, the answer says a reset is needed, and
	// does not count towards the lockout.
	var sealedSeed string
	if err := a.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		if err := tx.QueryRow(t.Context(), "SELECT seed_ciphertext FROM user_totp WHERE user_id = $1", bob.ID).Scan(&sealedSeed); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), "UPDATE user_totp SET seed_ciphertext = 'vault:v1:***' WHERE user_id = $1", bob.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 12 {
		expect(t, partial.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+step(t, secret, 1)+`"}`), http.StatusConflict, "MFA_SEED_UNREADABLE")
	}
	if err := a.db.InSystem(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "UPDATE user_totp SET seed_ciphertext = $2 WHERE user_id = $1", bob.ID, sealedSeed)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Resetting another user's second factor is for installation
	// administrators; it ends that user's sessions.
	eve := a.loginState(t, "eve", "complete")
	expect(t, eve.do(http.MethodDelete, "/api/v1/users/"+bob.ID.String()+"/mfa", ""), http.StatusForbidden, "FORBIDDEN")
	// A role granted during a session opened without a second factor
	// requires one at once.
	if _, err := a.authz.Bind(t.Context(), store.SystemOrgID, authz.RoleOrgAuditor, eveUser.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	expect(t, eve.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "MFA_REQUIRED")
	root := a.loginState(t, "root", "enroll")
	expect(t, root.do(http.MethodDelete, "/api/v1/users/"+bob.ID.String()+"/mfa", ""), http.StatusForbidden, "MFA_REQUIRED")
	rec = root.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	rootSecret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = root.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, rootSecret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	root.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	expect(t, root.do(http.MethodDelete, "/api/v1/users/"+bob.ID.String()+"/mfa", ""), http.StatusNoContent, "")
	expect(t, s.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, root.do(http.MethodDelete, "/api/v1/users/"+bob.ID.String()+"/mfa", ""), http.StatusNotFound, "NOT_FOUND")
	a.loginState(t, "bob", "complete")

	// Bob enrols again and removes it himself.
	s = a.loginState(t, "bob", "complete")
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	secret = decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	s.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/totp/disable", `{"code":"`+step(t, secret, 1)+`"}`), http.StatusNoContent, "")
	a.loginState(t, "bob", "complete")
}

func TestBreakGlassResetMFA(t *testing.T) {
	a := newTestAPI(t)
	withMFA(a)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	root := a.loginState(t, "root", "enroll")
	rec := root.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	secret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	expect(t, root.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`), http.StatusOK, "")
	a.loginState(t, "root", "verify")

	env := app.CommandEnv{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	res, err := resetMFA(t.Context(), a.db, env, "root")
	if err != nil || res["removed"] != true {
		t.Fatalf("reset: %v %v", res, err)
	}
	if _, err := resetMFA(t.Context(), a.db, env, "nobody"); err == nil {
		t.Fatal("unknown user accepted")
	}
	// The administrator signs in again and must enrol anew.
	a.loginState(t, "root", "enroll")
}

// Without the obligation, an administrator who has not enrolled is
// flagged in the session so that the console can warn them; a member
// without a role and an enrolled administrator are not.
func TestAdminWithoutMFAFlag(t *testing.T) {
	flag := func(s *session) any {
		t.Helper()
		rec := s.do(http.MethodGet, "/api/v1/auth/session", "")
		expect(t, rec, http.StatusOK, "")
		return decode[map[string]any](t, rec)["admin_without_mfa"]
	}
	a := newTestAPI(t)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	org, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(org.ID, "bob", "")
	if got := flag(a.login("root")); got != true {
		t.Fatalf("admin without MFA, no sealer: %v", got)
	}
	if got := flag(a.login("bob")); got != nil {
		t.Fatalf("member: %v", got)
	}

	// With second factors available but not required, enrolling clears
	// the flag.
	b := newTestAPI(t)
	b.srv.MFA = mfa.New(b.db, &fakeTransit{})
	b.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	root := b.loginState(t, "root", "complete")
	if got := flag(root); got != true {
		t.Fatalf("admin before enrolling: %v", got)
	}
	rec := root.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = root.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	root.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	if got := flag(root); got != nil {
		t.Fatalf("admin after enrolling: %v", got)
	}
}

// TestEveryUserEnrols covers BASTION_MFA_REQUIRE_USERS (ADR-0089): on by
// default, every user enrols as administrators do, except after an
// identity provider that checks the second factor itself; off, only
// administrators must.
func TestEveryUserEnrols(t *testing.T) {
	a := newTestAPI(t)
	withMFA(a)
	a.user(store.SystemOrgID, "bob", "")
	eve := a.user(store.SystemOrgID, "eve", "")
	a.user(store.SystemOrgID, "carl", "")

	// Bob holds no role: his session can only set up an app.
	bob := a.loginState(t, "bob", "enroll")
	expect(t, bob.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "MFA_REQUIRED")
	rec := bob.do(http.MethodGet, "/api/v1/me/mfa", "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["required"] != true || st["security_key_required"] != false {
		t.Fatalf("status of bob %v", st)
	}
	rec = bob.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct{ Secret string }](t, rec).Secret
	rec = bob.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+step(t, secret, 0)+`"}`)
	expect(t, rec, http.StatusOK, "")
	bob.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	expect(t, bob.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
	// He cannot remove it, and signs in with it from now on.
	expect(t, bob.do(http.MethodPost, "/api/v1/me/mfa/totp/disable", `{"code":"`+step(t, secret, 1)+`"}`), http.StatusConflict, "MFA_REQUIRED")
	a.loginState(t, "bob", "verify")

	// After a provider that checks the second factor (mfa: provider),
	// nothing more is asked; after one that does not (mfa: local), the
	// user enrols.
	c := auth.Client{Address: "192.0.2.10"}
	_, p, err := a.auth.OpenExternal(t.Context(), eve, "oidc", true, nil, c)
	if err != nil || p.MFA != auth.MFAComplete {
		t.Fatalf("delegated to the provider: %q, %v", p.MFA, err)
	}
	_, p, err = a.auth.OpenExternal(t.Context(), eve, "oidc", false, nil, c)
	if err != nil || p.MFA != auth.MFAEnroll {
		t.Fatalf("checked by BastionOS: %q, %v", p.MFA, err)
	}

	// Off: a user without a role signs in without a second factor.
	a.auth.SetRequireUserMFA(false)
	a.loginState(t, "carl", "complete")
}
