// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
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

func (f *fakeAuth) BeginCode(auth.Principal, auth.Client) (func(), error) { return func() {}, nil }
func (f *fakeAuth) CodeAccepted(auth.Principal)                           {}

func (f *fakeAuth) SecondFactorFailed(context.Context, auth.Principal, auth.Client) error {
	return nil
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

// A client of a private range, or behind Docker's NAT, is not a proxy:
// only the named hops of the stack may extend X-Forwarded-For.
func TestClientAddressProxyHosts(t *testing.T) {
	lookups := 0
	s := &Server{TrustedProxyHosts: &ProxyHosts{
		Names: []string{"web", "tls", "absent"},
		Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			lookups++
			switch name {
			case "web":
				return []netip.Addr{netip.MustParseAddr("172.18.0.5")}, nil
			case "tls":
				return []netip.Addr{netip.MustParseAddr("::ffff:172.18.0.9")}, nil
			}
			return nil, &net.DNSError{Name: name, IsNotFound: true}
		},
	}}
	for _, c := range []struct{ remote, xff, want string }{
		{"172.18.0.5:1", "10.77.0.5, 192.168.1.20", "192.168.1.20"},         // forged by a client of a private range
		{"172.18.0.5:1", "10.77.0.5, 172.18.0.1", "172.18.0.1"},             // forged behind Docker's NAT
		{"172.18.0.5:1", "10.77.0.5, 172.18.0.9", "10.77.0.5"},              // through the HTTPS front, which writes the header
		{"172.18.0.5:1", "6.6.6.6, 203.0.113.4, 172.18.0.9", "203.0.113.4"}, // behind the front, left entries ignored
		{"172.18.0.1:1", "10.77.0.5", "172.18.0.1"},                         // the API port, reached directly
		{"192.168.1.20:1", "10.77.0.5", "192.168.1.20"},                     // the same from a private range
		{"172.18.0.6:1", "10.77.0.5", "172.18.0.6"},                         // another container of the network
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", c.xff)
		if got := s.clientAddress(r); got != c.want {
			t.Errorf("%s / %q: %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
	if lookups != 3 {
		t.Errorf("%d lookups, want one per name while the answers are fresh", lookups)
	}
	// Ranges and names add up: a declared reverse proxy is believed.
	s.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.168.1.20/32")}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "172.18.0.5:1"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 10.77.0.5, 192.168.1.20")
	if got := s.clientAddress(r); got != "10.77.0.5" {
		t.Errorf("declared proxy: %s", got)
	}
	if got := (&Server{}).clientAddress(r); got != "172.18.0.5" {
		t.Errorf("no trusted proxy: %s", got)
	}
}

// A name that no longer resolves is trusted no more; a resolver that
// fails keeps the last addresses.
func TestProxyHostsRefresh(t *testing.T) {
	var err error
	p := &ProxyHosts{Names: []string{"web"}, Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.18.0.5")}, err
	}}
	web := netip.MustParseAddr("172.18.0.5")
	if !p.Contains(web) {
		t.Fatal("web is not trusted")
	}
	err, p.next = errors.New("resolver down"), time.Time{}
	if !p.Contains(web) {
		t.Error("a failing resolver dropped the last addresses")
	}
	err, p.next = &net.DNSError{IsNotFound: true}, time.Time{}
	if p.Contains(web) {
		t.Error("a name that is gone is still trusted")
	}
	for _, c := range []struct {
		in   string
		want bool
	}{{"web", true}, {"relay-entry", true}, {"proxy.example.com", true}, {"", false}, {"10.0.0.0/33", false}, {"a b", false}, {"-x", false}, {"10.0.0.300", false}} {
		if got := ValidProxyHost(c.in); got != c.want {
			t.Errorf("ValidProxyHost(%q) = %v", c.in, got)
		}
	}
}

func TestLoginWaitAnswer(t *testing.T) {
	for _, c := range []struct {
		wait   time.Duration
		after  string
		detail string
	}{
		{time.Second, "1", "Retry in a minute."},
		{59*time.Second + time.Millisecond, "60", "Retry in a minute."},
		{61 * time.Second, "61", "Retry in 2 minutes."},
		{15 * time.Minute, "900", "Retry in 15 minutes."},
	} {
		rec := httptest.NewRecorder()
		if err := loginWait(c.wait).VisitLoginResponse(rec); err != nil {
			t.Fatal(err)
		}
		var p apigen.Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != c.after ||
			p.Code != "RATE_LIMITED" || p.Detail == nil || *p.Detail != c.detail {
			t.Fatalf("%v: %d Retry-After=%q %+v", c.wait, rec.Code, rec.Header().Get("Retry-After"), p)
		}
	}
}
