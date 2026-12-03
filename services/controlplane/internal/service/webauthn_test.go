// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa/webauthntest"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Security keys and passkeys through the API (ADR-0056): added from a
// complete session with a TOTP code, then used at sign-in instead of a
// code.
func TestSecurityKeysThroughTheAPI(t *testing.T) {
	const origin, rpID = "https://bastion.example.test", "bastion.example.test"
	a := newTestAPI(t)
	seal := withMFA(a)
	if err := a.srv.MFA.SetWebAuthn(origin); err != nil {
		t.Fatal(err)
	}
	// The store's clock moves one TOTP step per code used.
	at := time.Now().UTC()
	a.srv.MFA.SetNow(func() time.Time { return at })
	var secret string
	next := func() string {
		t.Helper()
		at = at.Add(mfa.Period * time.Second)
		c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: mfa.Period, Digits: mfa.Digits, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	bob := a.user(store.SystemOrgID, "bob", "")
	// A user who need not have a second factor (only administrators must,
	// BASTION_MFA_REQUIRE_USERS=false) may still add one.
	a.auth.SetRequireUserMFA(false)
	s := a.loginState(t, "bob", "complete")

	status := func(s *session) map[string]any {
		t.Helper()
		rec := s.do(http.MethodGet, "/api/v1/me/mfa", "")
		expect(t, rec, http.StatusOK, "")
		return decode[map[string]any](t, rec)
	}
	if st := status(s); st["webauthn_available"] != true || st["security_keys"] != float64(0) {
		t.Fatalf("status %v", st)
	}
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"123456"}`), http.StatusConflict, "MFA_NOT_ENROLLED")

	rec := s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret = decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	s.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)

	// Adding a key takes a current code.
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"000000"}`), http.StatusUnauthorized, "INVALID_CODE")
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers %v", rec.Header())
	}
	opts := decode[struct {
		Options json.RawMessage `json:"options"`
	}](t, rec).Options
	key := webauthntest.New(t, origin, rpID)
	finish := func(s *session, name string, credential []byte) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"name": name, "credential": json.RawMessage(credential)})
		return s.do(http.MethodPost, "/api/v1/me/mfa/webauthn/finish", string(b))
	}
	expect(t, finish(s, "", key.Create(t, opts)), http.StatusBadRequest, "")
	rec = finish(s, "YubiKey", key.Create(t, opts))
	expect(t, rec, http.StatusCreated, "")
	added := decode[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](t, rec)
	if added.Name != "YubiKey" {
		t.Fatalf("added %s", rec.Body)
	}
	expect(t, finish(s, "Again", key.Create(t, opts)), http.StatusConflict, "NO_CEREMONY")
	rec = s.do(http.MethodGet, "/api/v1/me/mfa/webauthn", "")
	expect(t, rec, http.StatusOK, "")
	if items := decode[struct {
		Items []map[string]any `json:"items"`
	}](t, rec).Items; len(items) != 1 || items[0]["id"] != added.ID {
		t.Fatalf("keys %s", rec.Body)
	}
	// A key answering for another site is refused, and the request is
	// used up.
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	phish := webauthntest.New(t, "https://bastion.example.evil", rpID)
	expect(t, finish(s, "Phish", phish.Create(t, decode[struct {
		Options json.RawMessage `json:"options"`
	}](t, rec).Options)), http.StatusBadRequest, "KEY_REFUSED")
	// A full session has no second factor to give.
	expect(t, s.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/begin", ""), http.StatusConflict, "MFA_NOT_PENDING")

	// Signing in with the key.
	p := a.loginState(t, "bob", "verify")
	if st := status(p); st["security_keys"] != float64(1) || st["webauthn_available"] != true {
		t.Fatalf("partial status %v", st)
	}
	expect(t, p.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"`+next()+`"}`), http.StatusForbidden, "MFA_REQUIRED")
	expect(t, p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/finish", `{"credential":{}}`), http.StatusConflict, "NO_CEREMONY")
	begin := func(p *session) json.RawMessage {
		t.Helper()
		rec := p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/begin", "")
		expect(t, rec, http.StatusOK, "")
		return decode[struct {
			Options json.RawMessage `json:"options"`
		}](t, rec).Options
	}
	signIn := func(p *session, credential []byte) *httptest.ResponseRecorder {
		return p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/finish", `{"credential":`+string(credential)+`}`)
	}
	// A forged answer counts as a wrong code and uses the request up.
	opts = begin(p)
	forged := *key
	forged.Priv = webauthntest.New(t, origin, rpID).Priv
	expect(t, signIn(p, forged.Get(t, opts, bob.ID[:])), http.StatusUnauthorized, "INVALID_CODE")
	expect(t, signIn(p, key.Get(t, opts, bob.ID[:])), http.StatusConflict, "NO_CEREMONY")
	opts = begin(p)
	rec = signIn(p, key.Get(t, opts, bob.ID[:]))
	expect(t, rec, http.StatusOK, "")
	p.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	if decode[sessionBody](t, rec).MFAState != "complete" {
		t.Fatalf("session %s", rec.Body)
	}
	expect(t, p.do(http.MethodGet, "/api/v1/me/mfa/webauthn", ""), http.StatusOK, "")

	// Removing the key.
	expect(t, s.do(http.MethodDelete, "/api/v1/me/mfa/webauthn/"+added.ID, ""), http.StatusNoContent, "")
	expect(t, s.do(http.MethodDelete, "/api/v1/me/mfa/webauthn/"+added.ID, ""), http.StatusNotFound, "NOT_FOUND")
	p = a.loginState(t, "bob", "verify")
	expect(t, p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/begin", ""), http.StatusConflict, "NO_SECURITY_KEY")

	// Without a public URL, security keys are off.
	a.srv.MFA = mfa.New(a.db, seal)
	a.srv.MFA.SetNow(func() time.Time { return at })
	if st := status(s); st["webauthn_available"] != false {
		t.Fatalf("status without a public URL %v", st)
	}
	expect(t, s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"`+next()+`"}`), http.StatusServiceUnavailable, "WEBAUTHN_OFF")
	expect(t, p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/begin", ""), http.StatusServiceUnavailable, "WEBAUTHN_OFF")
}

// With the requirement on (ADR-0062), an administrator's code of the app
// only lets them register a first security key; with a key, the code is
// refused at sign-in and a recovery code stays the way back in.
func TestAdministratorsMustUseASecurityKey(t *testing.T) {
	const origin, rpID = "https://bastion.example.test", "bastion.example.test"
	a := newTestAPI(t)
	withMFA(a)
	if err := a.srv.MFA.SetWebAuthn(origin); err != nil {
		t.Fatal(err)
	}
	a.auth.SetRequireAdminKeys(true)
	at := time.Now().UTC()
	a.srv.MFA.SetNow(func() time.Time { return at })
	var secret string
	next := func() string {
		t.Helper()
		at = at.Add(mfa.Period * time.Second)
		c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: mfa.Period, Digits: mfa.Digits, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "bob", "")

	// The app first, as before; the session then waits for a key.
	s := a.loginState(t, "root", "enroll")
	rec := s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret = decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	conf := decode[struct {
		Codes   []string    `json:"recovery_codes"`
		Session sessionBody `json:"session"`
	}](t, rec)
	if conf.Session.MFAState != "enroll_key" {
		t.Fatalf("after the app: %s", rec.Body)
	}
	s.rotate(t, rec, conf.Session.CSRF)
	expect(t, s.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "SECURITY_KEY_REQUIRED")
	expect(t, s.do(http.MethodGet, "/api/v1/me/mfa/webauthn", ""), http.StatusForbidden, "SECURITY_KEY_REQUIRED")
	rec = s.do(http.MethodGet, "/api/v1/me/mfa", "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["security_key_required"] != true || st["security_keys"] != float64(0) {
		t.Fatalf("status %v", st)
	}

	// The next sign-in with a code is in the same place.
	p := a.loginState(t, "root", "verify")
	rec = p.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "enroll_key" {
		t.Fatalf("after a code: %s", rec.Body)
	}
	p.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	other := *p

	// Registering the key completes the session.
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/webauthn", `{"code":"`+next()+`"}`)
	expect(t, rec, http.StatusOK, "")
	key := webauthntest.New(t, origin, rpID)
	b, _ := json.Marshal(map[string]any{"name": "YubiKey", "credential": json.RawMessage(key.Create(t, decode[struct {
		Options json.RawMessage `json:"options"`
	}](t, rec).Options))})
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/webauthn/finish", string(b))
	expect(t, rec, http.StatusCreated, "")
	added := decode[struct {
		ID string `json:"id"`
	}](t, rec).ID
	rec = s.do(http.MethodGet, "/api/v1/auth/session", "")
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "complete" {
		t.Fatalf("after the key: %s", rec.Body)
	}
	expect(t, s.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusOK, "")
	// Only the session that registered the key: another one opened with a
	// code (someone else's, with a stolen password and code) has shown no
	// key and stays where it was.
	expect(t, other.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "SECURITY_KEY_REQUIRED")
	// The last key stays.
	expect(t, s.do(http.MethodDelete, "/api/v1/me/mfa/webauthn/"+added, ""), http.StatusConflict, "SECURITY_KEY_REQUIRED")

	// With a key, a code of the app no longer signs in, and is not used up.
	p = a.loginState(t, "root", "verify")
	code := next()
	expect(t, p.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+code+`"}`), http.StatusForbidden, "SECURITY_KEY_REQUIRED")
	expect(t, p.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"000000"}`), http.StatusUnauthorized, "INVALID_CODE")
	expect(t, p.do(http.MethodGet, "/api/v1/orgs", ""), http.StatusForbidden, "MFA_REQUIRED")
	// The key does.
	rec = p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/begin", "")
	expect(t, rec, http.StatusOK, "")
	rec = p.do(http.MethodPost, "/api/v1/auth/mfa/webauthn/finish", `{"credential":`+string(key.Get(t, decode[struct {
		Options json.RawMessage `json:"options"`
	}](t, rec).Options, root.ID[:]))+`}`)
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "complete" {
		t.Fatalf("with the key: %s", rec.Body)
	}
	// A recovery code is the way back in without the keys.
	p = a.loginState(t, "root", "verify")
	rec = p.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+conf.Codes[0]+`"}`)
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "complete" {
		t.Fatalf("with a recovery code: %s", rec.Body)
	}

	// Someone who is not an administrator is not concerned: they must
	// set up an app (ADR-0089), never a key.
	bob := a.loginState(t, "bob", "enroll")
	rec = bob.do(http.MethodGet, "/api/v1/me/mfa", "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["security_key_required"] != false {
		t.Fatalf("status of bob %v", st)
	}

	// Off again, the code signs in.
	a.auth.SetRequireAdminKeys(false)
	p = a.loginState(t, "root", "verify")
	rec = p.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+code+`"}`)
	expect(t, rec, http.StatusOK, "")
	if decode[sessionBody](t, rec).MFAState != "complete" {
		t.Fatalf("requirement off: %s", rec.Body)
	}
}
