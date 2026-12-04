// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

const (
	validCookie = "valid-session"
	validCSRF   = "csrf-token-0123456789abcdef0123456789"
)

var (
	testUser = iam.User{ID: uuid.MustParse("0193a9b0-6c1e-7cc4-9a51-2f3c8d7e1a42"), Username: "alice", DisplayName: "Alice", Status: iam.StatusActive}
	testOrg  = iam.Organization{ID: uuid.MustParse("00000000-0000-0000-0000-000000000001"), Slug: "system", DisplayName: "System", IsSystem: true, Status: iam.StatusActive}
)

type fakeAuth struct {
	loginErr  error
	loggedOut []uuid.UUID
	client    auth.Client
}

func principal() auth.Principal {
	return auth.Principal{User: testUser, MFA: auth.MFAComplete, Session: auth.Session{
		ID: uuid.MustParse("0193a9b0-6c1e-7cc4-9a51-000000000001"), UserID: testUser.ID, CSRFToken: validCSRF,
		ExpiresAt: time.Date(2030, 1, 1, 20, 0, 0, 0, time.UTC), IdleExpiresAt: time.Date(2030, 1, 1, 8, 30, 0, 0, time.UTC),
	}}
}

func (f *fakeAuth) Login(_ context.Context, user, pw string, c auth.Client) (string, auth.Principal, error) {
	f.client = c
	if f.loginErr != nil {
		return "", auth.Principal{}, f.loginErr
	}
	if user != "alice" || pw != "correct horse battery" {
		return "", auth.Principal{}, auth.ErrInvalidCredentials
	}
	return validCookie, principal(), nil
}

func (f *fakeAuth) Authenticate(_ context.Context, cookie string) (auth.Principal, error) {
	switch cookie {
	case validCookie:
		return principal(), nil
	case "db-down":
		return auth.Principal{}, errors.New("connection refused")
	case "partial":
		p := principal()
		p.MFA = auth.MFAVerify
		return p, nil
	case "enrol":
		p := principal()
		p.MFA = auth.MFAEnroll
		return p, nil
	}
	return auth.Principal{}, auth.ErrUnauthenticated
}

func (f *fakeAuth) Logout(_ context.Context, s auth.Session) error {
	f.loggedOut = append(f.loggedOut, s.ID)
	return nil
}

func (f *fakeAuth) CompleteMFA(context.Context, auth.Principal, auth.Client, string,
	func(context.Context, pgx.Tx) error) (string, auth.Principal, error) {
	return "", auth.Principal{}, errors.New("not faked")
}

func (f *fakeAuth) SecondFactorFailed(context.Context, auth.Principal, auth.Client) (bool, error) {
	return false, nil
}

func (f *fakeAuth) OpenExternal(context.Context, iam.User, string, bool, map[string]any, auth.Client) (string, auth.Principal, error) {
	return "", auth.Principal{}, auth.ErrInvalidCredentials
}

func (f *fakeAuth) Refused(context.Context, string, string, *iam.User, string, map[string]any, auth.Client) error {
	return auth.ErrInvalidCredentials
}

func (f *fakeAuth) AllowAttempt(auth.Client) bool            { return true }
func (f *fakeAuth) Attempt(auth.Client) (auth.Attempt, bool) { return auth.Attempt{}, true }
func (f *fakeAuth) Pending(auth.Attempt)                     {}
func (f *fakeAuth) Succeeded(auth.Attempt, int)              {}

func (f *fakeAuth) MFARequired(context.Context, uuid.UUID) (bool, error) { return false, nil }
func (f *fakeAuth) KeyRequired(context.Context, uuid.UUID) (bool, error) { return false, nil }

func (f *fakeAuth) SetPassword(context.Context, iam.User, string) error { return nil }

type fakeDirectory struct{}

func (fakeDirectory) GetPreferences(context.Context, uuid.UUID) (iam.Preferences, error) {
	return iam.DefaultPreferences(), nil
}

func (fakeDirectory) UserOrganizations(context.Context, uuid.UUID) ([]uuid.UUID, error) {
	return []uuid.UUID{testOrg.ID}, nil
}

func (fakeDirectory) GetOrganization(_ context.Context, id uuid.UUID) (iam.Organization, error) {
	if id == testOrg.ID {
		return testOrg, nil
	}
	return iam.Organization{}, iam.ErrNotFound
}

func signIn(r *http.Request) {
	r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: validCookie})
	r.Header.Set(auth.CSRFHeader, validCSRF)
}

func request(method, path, body string, cookie, csrf string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: cookie})
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}
	return req
}

func serve(mux http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	return rec
}

func TestProtectedOperationsNeedASession(t *testing.T) {
	mux := newMux(t, true)
	for _, c := range []struct {
		name, method, path, body, cookie, csrf string
		status                                 int
		code                                   string
	}{
		{"no cookie", http.MethodGet, "/api/v1/orgs", "", "", "", 401, "UNAUTHENTICATED"},
		{"unknown session", http.MethodGet, "/api/v1/orgs", "", "forged", "", 401, "UNAUTHENTICATED"},
		{"session lookup fails", http.MethodGet, "/api/v1/orgs", "", "db-down", "", 503, "UNAVAILABLE"},
		// Authentication comes before validation: no detail for anonymous callers.
		{"invalid input, anonymous", http.MethodGet, "/api/v1/orgs/not-a-uuid", "", "", "", 401, "UNAUTHENTICATED"},
		{"no csrf", http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`, validCookie, "", 403, "CSRF_FAILED"},
		{"wrong csrf", http.MethodPatch, "/api/v1/orgs/" + testOrg.ID.String(), `{"status":"disabled"}`, validCookie, "nope", 403, "CSRF_FAILED"},
		{"logout without csrf", http.MethodPost, "/api/v1/auth/logout", "", validCookie, "", 403, "CSRF_FAILED"},
		{"session without cookie", http.MethodGet, "/api/v1/auth/session", "", "", "", 401, "UNAUTHENTICATED"},
		// A session whose second factor is pending reaches only its own steps.
		{"code pending", http.MethodGet, "/api/v1/orgs", "", "partial", "", 403, "MFA_REQUIRED"},
		{"enrolment pending", http.MethodGet, "/api/v1/orgs", "", "enrol", "", 403, "MFA_REQUIRED"},
		{"code pending, write", http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`, "partial", validCSRF, 403, "MFA_REQUIRED"},
		{"code pending, csrf first", http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"Acme"}`, "partial", "", 403, "CSRF_FAILED"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := serve(mux, request(c.method, c.path, c.body, c.cookie, c.csrf))
			if rec.Code != c.status || decodeProblem(t, rec).Code != c.code {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
		})
	}
	// Public operations stay public.
	if rec := serve(mux, request(http.MethodGet, "/api/v1/system/health", "", "", "")); rec.Code != http.StatusOK {
		t.Errorf("health: %d", rec.Code)
	}
	// A partial session may read itself and log out.
	rec := serve(mux, request(http.MethodGet, "/api/v1/auth/session", "", "partial", ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mfa_state":"verify"`) {
		t.Errorf("partial session: %d %s", rec.Code, rec.Body)
	}
	if rec := serve(mux, request(http.MethodPost, "/api/v1/auth/logout", "", "enrol", validCSRF)); rec.Code != http.StatusNoContent {
		t.Errorf("partial logout: %d %s", rec.Code, rec.Body)
	}
}

func TestLoginSessionLogout(t *testing.T) {
	fa := &fakeAuth{}
	s := &Server{Auth: fa, Directory: fakeDirectory{}, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	mux := http.NewServeMux()
	if err := Mount(mux, s, discard()); err != nil {
		t.Fatal(err)
	}

	req := request(http.MethodPost, "/api/v1/auth/login", `{"username":"alice","password":"correct horse battery"}`, "", "")
	req.RemoteAddr = "10.1.2.3:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.9.9.9")
	req.Header.Set("User-Agent", "browser")
	rec := serve(mux, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	if fa.client.Address != "203.0.113.9" || fa.client.UserAgent != "browser" {
		t.Errorf("client %+v", fa.client)
	}
	set := rec.Header().Get("Set-Cookie")
	for _, want := range []string{auth.CookieName + "=" + validCookie, "Path=/", "HttpOnly", "Secure", "SameSite=Strict", "Expires="} {
		if !strings.Contains(set, want) {
			t.Errorf("Set-Cookie %q lacks %q", set, want)
		}
	}
	if strings.Contains(set, "Domain") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("cookie scope or caching: %q %q", set, rec.Header().Get("Cache-Control"))
	}
	var info struct {
		CSRFToken     string `json:"csrf_token"`
		User          struct{ Username string }
		Organizations []struct{ Slug string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || info.CSRFToken != validCSRF || info.User.Username != "alice" ||
		len(info.Organizations) != 1 || info.Organizations[0].Slug != "system" {
		t.Fatalf("body %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "correct horse") {
		t.Fatal("password echoed")
	}

	if rec := serve(mux, request(http.MethodGet, "/api/v1/auth/session", "", validCookie, "")); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), validCSRF) {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	rec = serve(mux, request(http.MethodPost, "/api/v1/auth/logout", "", validCookie, validCSRF))
	if rec.Code != http.StatusNoContent || len(fa.loggedOut) != 1 || !strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout: %d %v %q", rec.Code, fa.loggedOut, rec.Header().Get("Set-Cookie"))
	}
	// The browser's cache is cleared, not its storage (language, layout).
	if got := rec.Header().Get("Clear-Site-Data"); got != `"cache"` {
		t.Fatalf("Clear-Site-Data %q", got)
	}
}

func TestLoginErrors(t *testing.T) {
	for _, c := range []struct {
		err    error
		body   string
		status int
		code   string
	}{
		{nil, `{"username":"alice","password":"wrong"}`, 401, "INVALID_CREDENTIALS"},
		{auth.ErrRateLimited, `{"username":"alice","password":"x"}`, 429, "RATE_LIMITED"},
		{auth.ErrBusy, `{"username":"alice","password":"x"}`, 503, "UNAVAILABLE"},
		{nil, `{"username":"alice"}`, 400, "VALIDATION_FAILED"},
		{nil, `{"username":"alice","password":"x","admin":true}`, 400, "VALIDATION_FAILED"},
	} {
		mux := http.NewServeMux()
		if err := Mount(mux, &Server{Auth: &fakeAuth{loginErr: c.err}, Directory: fakeDirectory{}}, discard()); err != nil {
			t.Fatal(err)
		}
		rec := serve(mux, request(http.MethodPost, "/api/v1/auth/login", c.body, "", ""))
		if rec.Code != c.status || decodeProblem(t, rec).Code != c.code {
			t.Errorf("%v %s: %d %s", c.err, c.body, rec.Code, rec.Body)
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Errorf("failed login set a cookie")
		}
	}
	// Without a database, login is unavailable and nothing is authenticated.
	mux := http.NewServeMux()
	if err := Mount(mux, &Server{}, discard()); err != nil {
		t.Fatal(err)
	}
	if rec := serve(mux, request(http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`, "", "")); rec.Code != 503 {
		t.Errorf("no database: %d", rec.Code)
	}
	if rec := serve(mux, request(http.MethodGet, "/api/v1/orgs", "", validCookie, "")); rec.Code != 401 {
		t.Errorf("no database, cookie: %d", rec.Code)
	}
}

func TestClientAddress(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.1:1", "198.51.100.7", "203.0.113.1"},                  // untrusted peer: header ignored
		{"10.0.0.1:1", "198.51.100.7", "198.51.100.7"},                    // trusted proxy
		{"10.0.0.1:1", "6.6.6.6, 198.51.100.7, 10.0.0.2", "198.51.100.7"}, // spoofed left entries ignored
		{"10.0.0.1:1", "garbage", "10.0.0.1"},
		{"[::ffff:10.0.0.1]:1", "", "10.0.0.1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := clientAddress(r, trusted); got != c.want {
			t.Errorf("%s / %q: %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}
