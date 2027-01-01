// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBao is a minimal OpenBao HTTP API: AppRole login, capabilities-self,
// mount introspection, token lookup and revocation.
type fakeBao struct {
	mu        sync.Mutex
	caps      map[string][]string // path -> capabilities; missing = deny
	kvType    string
	kvVersion string
	revoked   bool
	logins    int
	namespace string
	wiped     bool          // OpenBao started again from empty storage: the token is unknown
	down      bool          // sealed: every request answers 503
	hang      chan struct{} // set: requests wait for it to close (a paused OpenBao)
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.hang != nil {
		select {
		case <-f.hang:
		case <-r.Context().Done():
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.namespace = r.Header.Get("X-Vault-Namespace")
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	switch {
	case f.down:
		w.WriteHeader(http.StatusServiceUnavailable)
		write(map[string]any{"errors": []string{"Vault is sealed"}})
	case r.URL.Path == "/v1/auth/approle/login":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Header.Get("X-Vault-Token") != "" || body["role_id"] != "rid" || body["secret_id"] != "sid" {
			w.WriteHeader(http.StatusBadRequest)
			// Like a careless backend or proxy, echo what was submitted.
			write(map[string]any{"errors": []string{"invalid role or secret ID " + body["secret_id"]}})
			return
		}
		f.logins++
		f.wiped = false
		write(map[string]any{"auth": map[string]any{"client_token": "s.test", "lease_duration": 3600, "renewable": true, "policies": []string{"bastionos-controlplane"}}})
	case r.Header.Get("X-Vault-Token") != "s.test" || f.wiped:
		w.WriteHeader(http.StatusForbidden)
		write(map[string]any{"errors": []string{"permission denied"}})
	case r.URL.Path == "/v1/sys/capabilities-self":
		var body struct{ Paths []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		data := map[string]any{}
		for _, p := range body.Paths {
			c, ok := f.caps[p]
			if !ok {
				c = []string{"deny"}
			}
			data[p] = c
		}
		write(map[string]any{"data": data})
	case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
		switch strings.TrimPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/") {
		case "pam/kv":
			write(map[string]any{"data": map[string]any{"type": f.kvType, "options": map[string]any{"version": f.kvVersion}}})
		case "pam/transit":
			write(map[string]any{"data": map[string]any{"type": "transit"}})
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	case r.URL.Path == "/v1/auth/token/lookup-self":
		write(map[string]any{"data": map[string]any{"ttl": 3600}})
	case r.URL.Path == "/v1/auth/token/revoke-self":
		f.revoked = true
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func grantAll(component string, c *Config) map[string][]string {
	reqs, _ := Requirements(component, c)
	out := map[string][]string{}
	for _, r := range reqs {
		out[r.probe()] = r.Capabilities
	}
	return out
}

func testClient(t *testing.T, f *fakeBao, component string) *Client {
	t.Helper()
	return testClientOn(t, f, f, component)
}

// testClientOn builds a client of component against h, which serves f's
// login and capabilities.
func testClientOn(t *testing.T, h http.Handler, f *fakeBao, component string) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	rid, sid := filepath.Join(dir, "rid"), filepath.Join(dir, "sid")
	_ = os.WriteFile(rid, []byte("rid\n"), 0o600)
	_ = os.WriteFile(sid, []byte("sid"), 0o600)
	cfg, err := load(map[string]string{
		"BASTION_OPENBAO_ADDR": srv.URL, "BASTION_OPENBAO_ALLOW_HTTP": "true",
		"BASTION_OPENBAO_NAMESPACE": "security/pam", "BASTION_OPENBAO_AUTH_METHOD": "approle",
		"BASTION_OPENBAO_AUTH_ROLE":            "bastionos-" + component,
		"BASTION_OPENBAO_APPROLE_ROLE_ID_FILE": rid, "BASTION_OPENBAO_APPROLE_SECRET_ID_FILE": sid,
		"BASTION_OPENBAO_KV_MOUNT": "pam/kv", "BASTION_OPENBAO_TRANSIT_MOUNT": "pam/transit",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.caps == nil {
		f.caps = grantAll(component, cfg)
	}
	c, err := NewClient(cfg, component, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckPassesWithShippedPolicy(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "controlplane")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.namespace != "security/pam" {
		t.Errorf("namespace header %q", f.namespace)
	}
	rep := c.Check(t.Context())
	if !rep.OK || len(rep.Problems) != 0 || len(rep.Mounts) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	if err := c.HealthCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), "s.test") || strings.Contains(string(b), "sid") {
		t.Fatalf("report leaks a credential: %s", b)
	}
	c.revoke()
	if !f.revoked || c.Authenticated() {
		t.Fatal("token not revoked")
	}
}

func TestCheckReportsMissingCapabilitiesAndWrongMount(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "1"}
	c := testClient(t, f, "controlplane")
	delete(f.caps, "pam/transit/sign/"+TransitKeyAuditCheckpoints)
	f.caps["pam/kv/data/orgs/preflight/check"] = []string{"read"}
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	rep := c.Check(t.Context())
	joined := strings.Join(rep.Problems, "\n")
	for _, want := range []string{"pam/transit/sign/audit-checkpoints: missing update", "pam/kv/data/orgs/*: missing create, update, delete", "mount pam/kv: expected kv v2, found kv v1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing problem %q in:\n%s", want, joined)
		}
	}
	if rep.OK {
		t.Fatal("check passed")
	}
}

func TestCheckRejectsRootAndWarnsOnOverPrivilege(t *testing.T) {
	f := &fakeBao{caps: map[string][]string{}}
	c := testClient(t, f, "ssh-gateway")
	for _, p := range append([]string{"sys/wrapping/lookup", "sys/wrapping/unwrap"}, overPrivilegeProbes...) {
		f.caps[p] = []string{"root"}
	}
	for _, r := range selfToken {
		f.caps[r.Path] = []string{"root"}
	}
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rep := c.Check(t.Context()); rep.OK || !strings.Contains(strings.Join(rep.Problems, " "), "root capabilities") {
		t.Fatalf("root token accepted: %+v", rep)
	}

	f2 := &fakeBao{}
	c2 := testClient(t, f2, "ssh-gateway")
	f2.caps["sys/policies/acl/bastionos-preflight-probe"] = []string{"create", "update"}
	if err := c2.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	rep := c2.Check(t.Context())
	if !rep.OK || len(rep.Warnings) != 1 {
		t.Fatalf("over-privilege must warn without failing: %+v", rep)
	}
}

func TestLoginFailureDoesNotLeakCredentials(t *testing.T) {
	f := &fakeBao{}
	c := testClient(t, f, "db-gateway")
	_ = os.WriteFile(c.cfg.SecretIDFile, []byte("wrong-secret-id"), 0o600)
	err := c.Login(t.Context())
	if err == nil || strings.Contains(err.Error(), "wrong-secret-id") || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("login error: %v", err)
	}
	if c.Authenticated() {
		t.Fatal("authenticated after failed login")
	}
}

func TestRenderPolicyMatchesRequirements(t *testing.T) {
	cfg := &Config{KVMount: "pam/kv", TransitMount: "pam/transit", Namespace: "security/pam"}
	for _, comp := range Components {
		hcl, err := RenderPolicy(comp, cfg)
		if err != nil {
			t.Fatal(err)
		}
		reqs, _ := Requirements(comp, cfg)
		for _, r := range reqs {
			if !strings.Contains(hcl, `path "`+r.Path+`"`) {
				t.Errorf("%s: %s not in policy", comp, r.Path)
			}
		}
		if comp != "controlplane" && strings.Contains(hcl, "pam/kv") {
			t.Errorf("%s policy grants KV access:\n%s", comp, hcl)
		}
	}
	if _, err := RenderPolicy("web", cfg); err == nil {
		t.Fatal("unknown component accepted")
	}
}

func TestRequirementMissing(t *testing.T) {
	r := Requirement{Capabilities: []string{"read", "update"}}
	if m := r.Missing([]string{"read"}); len(m) != 1 || m[0] != "update" {
		t.Fatal(m)
	}
	if m := r.Missing([]string{"root"}); m != nil {
		t.Fatal(m)
	}
	if m := r.Missing([]string{"deny", "read"}); len(m) != 2 {
		t.Fatal(m)
	}
}

// An OpenBao that forgot the token (started again from empty storage, or
// the token revoked) answers 403: the readiness check sees it and the
// client logs in again at once, not at its next renewal.
func TestLogsInAgainWhenTheTokenIsRefused(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "controlplane")
	c.grace = 0
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	go c.Run(t.Context())
	f.mu.Lock()
	f.wiped = true
	f.mu.Unlock()
	if err := c.HealthCheck(t.Context()); err == nil {
		t.Fatal("health check passed with a refused token")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		logins := f.logins
		f.mu.Unlock()
		if logins == 2 && c.Authenticated() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("logins %d: no new login after the refusal", logins)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := c.HealthCheck(t.Context()); err != nil {
		t.Fatalf("after the new login: %v", err)
	}
}

// waitLogins waits for the n-th login, with a token held.
func waitLogins(t *testing.T, f *fakeBao, c *Client, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		logins := f.logins
		f.mu.Unlock()
		if logins == n && c.Authenticated() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("logins %d, want %d with a valid token", logins, n)
		}
	}
}

// expire makes the token c holds as old as one obtained a lifetime ago.
func (f *fakeBao) expire(c *Client) {
	f.mu.Lock()
	f.wiped = true
	f.mu.Unlock()
	c.mu.Lock()
	c.loggedIn = c.loggedIn.Add(-2 * time.Hour)
	c.expiresAt = c.expiresAt.Add(-2 * time.Hour)
	c.mu.Unlock()
}

// A gateway logs in at start, then waits on standby, where nothing renews
// its token (ADR-0143). When it takes over after the token's lifetime, it
// logs in again at once and does not serve without OpenBao for an hour.
func TestLogsInAgainAfterALongStandby(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "ssh-gateway")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.expire(c)
	go c.Run(t.Context())
	waitLogins(t, f, c, 2)
	if err := c.HealthCheck(t.Context()); err != nil {
		t.Fatalf("after the new login: %v", err)
	}
}

// A token still good when the wait ends is renewed, not replaced.
func TestKeepsAValidTokenAfterAStandby(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "ssh-gateway")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.expiresAt = c.expiresAt.Add(-30 * time.Minute)
	go c.Run(t.Context())
	time.Sleep(200 * time.Millisecond)
	waitLogins(t, f, c, 1)
}

// The token expires while the service serves (renewals lost, machine
// suspended): the readiness check has the client log in again.
func TestLogsInAgainWhenTheTokenExpired(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "ssh-gateway")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	go c.Run(t.Context())
	time.Sleep(200 * time.Millisecond) // the watcher runs
	f.expire(c)
	if err := c.HealthCheck(t.Context()); err == nil {
		t.Fatal("health check passed with an expired token")
	}
	waitLogins(t, f, c, 2)
}

// A token just obtained is kept even if it is refused, so that a policy
// without lookup-self cannot turn the readiness check into a login loop.
func TestFreshTokenIsKeptWhenRefused(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	c := testClient(t, f, "controlplane")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.wiped = true
	_ = c.HealthCheck(t.Context())
	select {
	case <-c.refused:
		t.Fatal("a token just obtained was dropped")
	default:
	}
}
