// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

const testTarget = "alice#deploy@k8s"

// fakeCP is the control plane: one token, for one target.
type fakeCP struct {
	mu         sync.Mutex
	grant      dbcore.Grant
	n          int
	decided    int
	ended      map[string]string
	commands   []string
	policies   map[string]string // command -> action of the policy that matched
	terminate  bool
	recordDown bool
}

func (c *fakeCP) Database(_ context.Context, token, user, _ string) (dbcore.Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.decided++
	if token == "bdt_denied" {
		return dbcore.Grant{}, &dbcore.APIError{Status: 403, Code: "ACCESS_DENIED"}
	}
	if token != "bdt_good" || user != testTarget {
		return dbcore.Grant{}, &dbcore.APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	c.n++
	g := c.grant
	g.ID = fmt.Sprintf("conn-%d", c.n)
	return g, nil
}

func (c *fakeCP) Start(context.Context, dbcore.Grant) error { return nil }

func (c *fakeCP) End(_ context.Context, g dbcore.Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended[g.ID] = reason
	return nil
}

func (c *fakeCP) Heartbeat(context.Context, dbcore.Grant) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminate, nil
}

func (c *fakeCP) Commands(_ context.Context, _ dbcore.Grant, items []dbcore.CommandItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recordDown {
		return errors.New("control plane unreachable")
	}
	for _, it := range items {
		if it.Source != "kubernetes" || it.Channel != 1 || it.ID == "" {
			return errors.New("bad item")
		}
		c.commands = append(c.commands, it.Command)
		if it.Policy != nil {
			c.policies[it.Command] = it.Policy.Action
		}
	}
	return nil
}

func (c *fakeCP) snapshot() (map[string]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.ended), append([]string(nil), c.commands...)
}

type fakeVault struct{ secret map[string]string }

func (v fakeVault) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	return v.secret, nil
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

// seen is what the API server received.
type seen struct {
	mu       sync.Mutex
	requests []string
	auth     []string
	extra    []string // headers the gateway must not relay
	// protocols are the WebSocket subprotocols and extensions offered.
	protocols []string
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
	s.protocols = append(s.protocols, r.Header.Get("Sec-WebSocket-Protocol")+"|"+r.Header.Get("Sec-WebSocket-Extensions"))
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	for h := range r.Header {
		if l := strings.ToLower(h); strings.HasPrefix(l, "impersonate-") || l == "cookie" || strings.HasPrefix(l, "x-remote-") {
			s.extra = append(s.extra, h)
		}
	}
}

func (s *seen) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

type harness struct {
	cp     *fakeCP
	api    *seen
	srv    *Server
	addr   string
	client *http.Client
	cancel context.CancelFunc
	done   chan struct{}
}

type option func(*Server, map[string]string)

// newHarness starts an API server and the gateway in front of it.
func newHarness(t *testing.T, policies []cmdpolicy.Rule, opts ...option) *harness {
	t.Helper()
	api := &seen{}
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.add(r)
		switch {
		case strings.HasSuffix(r.URL.Path, "/exec") && strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
			wsExec(w, r)
		case strings.HasSuffix(r.URL.Path, "/exec"):
			// An upgraded stream: it echoes what it reads.
			hj, _ := w.(http.Hijacker)
			conn, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw)
		case r.URL.Query().Get("watch") == "true":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"type":"ADDED"}`+"\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind":"PodList","items":[]}`)
		}
	}))
	t.Cleanup(cluster.Close)
	u, _ := url.Parse(cluster.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cluster.Certificate().Raw}))
	cp := &fakeCP{
		grant: dbcore.Grant{OrgID: "org", AssetName: "k8s", Address: host, Port: p, Username: "deploy",
			CredentialType: "token", ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: policies},
		ended: map[string]string{}, policies: map[string]string{},
	}
	secret := map[string]string{"token": "sa-token", "ca_certificate": ca}
	srv := &Server{CP: cp, Vault: fakeVault{secret: secret}, TLS: selfSigned(t),
		Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})), HeartbeatInterval: 50 * time.Millisecond}
	for _, o := range opts {
		o(srv, secret)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{cp: cp, api: api, srv: srv, addr: ln.Addr().String(), cancel: cancel, done: make(chan struct{}),
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}} // #nosec G402 -- the test's own gateway
	go func() {
		defer close(h.done)
		if err := srv.Serve(ctx, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-h.done
	})
	return h
}

// do sends a request through the gateway and returns its status and body.
func (h *harness) do(t *testing.T, method, path, token string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "https://"+h.addr+"/clusters/"+url.PathEscape(testTarget)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// message is the message of a Kubernetes Status.
func message(t *testing.T, body string) string {
	t.Helper()
	var s struct {
		Kind, Message string
	}
	if err := json.Unmarshal([]byte(body), &s); err != nil || s.Kind != "Status" {
		t.Fatalf("not a Status: %s", body)
	}
	return s.Message
}

func TestRelay(t *testing.T) {
	h := newHarness(t, nil)
	code, body := h.do(t, "GET", "/api/v1/namespaces/prod/pods?labelSelector=app%3Dweb", "bdt_good", "Cookie", "a=b", "X-Remote-User", "root")
	if code != 200 || !strings.Contains(body, "PodList") {
		t.Fatalf("GET pods = %d %s", code, body)
	}
	code, _ = h.do(t, "DELETE", "/apis/apps/v1/namespaces/prod/deployments/web", "bdt_good")
	if code != 200 {
		t.Fatalf("DELETE = %d", code)
	}
	_, cmds := h.cp.snapshot()
	want := []string{"get pods -n prod -l app=web", "delete deployments.apps/web -n prod"}
	if strings.Join(cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("recorded %q, want %q", cmds, want)
	}
	h.api.mu.Lock()
	reqs, auth, extra := h.api.requests, h.api.auth, h.api.extra
	h.api.mu.Unlock()
	if reqs[0] != "GET /api/v1/namespaces/prod/pods?labelSelector=app%3Dweb" {
		t.Errorf("API server got %q", reqs[0])
	}
	for _, a := range auth {
		if a != "Bearer sa-token" {
			t.Errorf("API server got Authorization %q", a)
		}
	}
	if len(extra) > 0 {
		t.Errorf("API server got the client's headers %v", extra)
	}
	h.cp.mu.Lock()
	n := h.cp.n
	h.cp.mu.Unlock()
	if n != 1 {
		t.Errorf("%d connections for two requests, want one", n)
	}
}

func TestRefusals(t *testing.T) {
	h := newHarness(t, nil)
	for _, c := range []struct {
		name, method, path, token string
		header                    []string
		code                      int
	}{
		{"no token", "GET", "/api/v1/pods", "", nil, 401},
		{"not a connection token", "GET", "/api/v1/pods", "eyJhbGciOi", nil, 401},
		{"wrong token", "GET", "/api/v1/pods", "bdt_wrong", nil, 401},
		{"denied", "GET", "/api/v1/pods", "bdt_denied", nil, 403},
		{"impersonation", "GET", "/api/v1/pods", "bdt_good", []string{"Impersonate-User", "admin"}, 403},
		{"impersonated group", "GET", "/api/v1/pods", "bdt_good", []string{"Impersonate-Group", "system:masters"}, 403},
		{"port-forward", "POST", "/api/v1/namespaces/prod/pods/db-0/portforward", "bdt_good", nil, 403},
		{"proxy", "GET", "/api/v1/namespaces/prod/services/web:80/proxy/", "bdt_good", nil, 403},
	} {
		code, body := h.do(t, c.method, c.path, c.token, c.header...)
		if code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, code, body, c.code)
			continue
		}
		_ = message(t, body)
	}
	// A path that names no target.
	resp, err := h.client.Get("https://" + h.addr + "/api/v1/pods")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("no target: %d", resp.StatusCode)
	}
	if n := h.api.count(); n != 0 {
		t.Errorf("the API server got %d requests", n)
	}
	if _, cmds := h.cp.snapshot(); len(cmds) != 0 {
		t.Errorf("recorded %q", cmds)
	}
	// A refused token is remembered for a while: the control plane is
	// not asked again.
	h.cp.mu.Lock()
	before := h.cp.decided
	h.cp.mu.Unlock()
	if code, _ := h.do(t, "GET", "/api/v1/pods", "bdt_wrong"); code != 401 {
		t.Errorf("wrong token again: %d", code)
	}
	h.cp.mu.Lock()
	after := h.cp.decided
	h.cp.mu.Unlock()
	if after != before {
		t.Errorf("the control plane was asked again for a refused token")
	}
}

func TestPoliciesAndRecording(t *testing.T) {
	h := newHarness(t, []cmdpolicy.Rule{
		{ID: "p1", Name: "no rm", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^rm\s+-rf`}},
		{ID: "p2", Name: "no secrets", Version: 1, Priority: 2, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^get secrets`}},
	})
	exec := "/api/v1/namespaces/prod/pods/web-1/exec?command=sh&command=-c&command=" + url.QueryEscape("id; rm -rf /data") + "&container=app"
	code, body := h.do(t, "POST", exec, "bdt_good")
	if code != 403 || !strings.Contains(message(t, body), "no rm") {
		t.Fatalf("exec rm -rf = %d %s", code, body)
	}
	code, body = h.do(t, "GET", "/api/v1/namespaces/prod/secrets", "bdt_good")
	if code != 403 || !strings.Contains(message(t, body), "no secrets") {
		t.Fatalf("get secrets = %d %s", code, body)
	}
	if n := h.api.count(); n != 0 {
		t.Fatalf("the API server got %d refused requests", n)
	}
	h.cp.mu.Lock()
	pol := maps.Clone(h.cp.policies)
	h.cp.mu.Unlock()
	if pol["exec pods/web-1 -n prod -c app -- sh -c 'id; rm -rf /data'"] != cmdpolicy.ActionDeny || pol["get secrets -n prod"] != cmdpolicy.ActionDeny {
		t.Fatalf("records of refused requests: %v", pol)
	}
	// Credentials on an exec's command line are recorded as ***.
	curl := "/api/v1/namespaces/prod/pods/web-1/exec?command=curl&command=-H&command=" +
		url.QueryEscape("Authorization: Bearer sensitive-value") + "&command=https%3A%2F%2Fexample.com"
	// The test's API server answers an exec without an upgrade with no
	// response: only the record matters here.
	_, _ = h.do(t, "POST", curl, "bdt_good")
	_, cmds := h.cp.snapshot()
	if last := cmds[len(cmds)-1]; strings.Contains(last, "sensitive-value") || !strings.Contains(last, "Bearer ***") {
		t.Fatalf("exec record %q", last)
	}
	// Nothing reaches the cluster unrecorded.
	h.cp.mu.Lock()
	h.cp.recordDown = true
	h.cp.mu.Unlock()
	relayed := h.api.count()
	code, body = h.do(t, "GET", "/api/v1/namespaces/prod/pods", "bdt_good")
	if code != 503 || message(t, body) != dbcore.NotRecorded {
		t.Fatalf("unrecorded request = %d %s", code, body)
	}
	if n := h.api.count(); n != relayed {
		t.Fatalf("the API server got an unrecorded request")
	}
}

func TestExecStream(t *testing.T) {
	h := newHarness(t, nil)
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- the test's own gateway
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	path := "/clusters/" + url.PathEscape(testTarget) + "/api/v1/namespaces/prod/pods/web-1/exec?command=sh&stdin=true"
	_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: k8s\r\nAuthorization: Bearer bdt_good\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n", path)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("exec = %d", resp.StatusCode)
	}
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("stream echoed %q, %v", buf, err)
	}
	if _, cmds := h.cp.snapshot(); len(cmds) != 1 || cmds[0] != "exec pods/web-1 -n prod -- sh" {
		t.Fatalf("recorded %q", cmds)
	}
	// An administrator's termination closes the stream.
	h.cp.mu.Lock()
	h.cp.terminate = true
	h.cp.mu.Unlock()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("the stream is still open after the termination")
	}
	waitFor(t, func() bool { ended, _ := h.cp.snapshot(); return ended["conn-1"] == dbcore.ReasonTerminated })
}

func TestWatchEndsWithTermination(t *testing.T) {
	h := newHarness(t, nil)
	req, _ := http.NewRequest("GET", "https://"+h.addr+"/clusters/"+url.PathEscape(testTarget)+"/api/v1/namespaces/prod/pods?watch=true", nil)
	req.Header.Set("Authorization", "Bearer bdt_good")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "ADDED") {
		t.Fatalf("watch event %q, %v", line, err)
	}
	if _, cmds := h.cp.snapshot(); len(cmds) != 1 || cmds[0] != "watch pods -n prod" {
		t.Fatalf("recorded %q", cmds)
	}
	h.cp.mu.Lock()
	h.cp.terminate = true
	h.cp.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.ReadAll(br)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch is still open after the termination")
	}
	waitFor(t, func() bool { ended, _ := h.cp.snapshot(); return ended["conn-1"] == dbcore.ReasonTerminated })
	// The next request opens a new connection, newly decided.
	h.cp.mu.Lock()
	h.cp.terminate = false
	h.cp.mu.Unlock()
	if code, _ := h.do(t, "GET", "/api/v1/namespaces/prod/pods", "bdt_good"); code != 200 {
		t.Fatalf("after termination: %d", code)
	}
	h.cp.mu.Lock()
	n := h.cp.n
	h.cp.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

func TestIdle(t *testing.T) {
	h := newHarness(t, nil, func(s *Server, _ map[string]string) { s.Idle = 200 * time.Millisecond })
	if code, _ := h.do(t, "GET", "/api/v1/pods", "bdt_good"); code != 200 {
		t.Fatal(code)
	}
	waitFor(t, func() bool { ended, _ := h.cp.snapshot(); return ended["conn-1"] == "idle" })
	if code, _ := h.do(t, "GET", "/api/v1/pods", "bdt_good"); code != 200 {
		t.Fatal(code)
	}
	h.cp.mu.Lock()
	n := h.cp.n
	h.cp.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

func TestUpstreamVerified(t *testing.T) {
	// Without the cluster's authority, its self-signed certificate is not
	// trusted: the gateway never relays to an unverified API server.
	h := newHarness(t, nil, func(_ *Server, secret map[string]string) { delete(secret, "ca_certificate") })
	code, body := h.do(t, "GET", "/api/v1/pods", "bdt_good")
	if code != http.StatusBadGateway {
		t.Fatalf("unverified API server: %d %s", code, body)
	}
	if n := h.api.count(); n != 0 {
		t.Fatal("the request reached an unverified API server")
	}
}

func TestNotATokenAccount(t *testing.T) {
	h := newHarness(t, nil)
	h.cp.grant.CredentialType = "password"
	code, body := h.do(t, "GET", "/api/v1/pods", "bdt_good")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("password account: %d %s", code, body)
	}
	waitFor(t, func() bool { ended, _ := h.cp.snapshot(); return ended["conn-1"] == "credential_type" })
}

func TestStop(t *testing.T) {
	h := newHarness(t, nil)
	if code, _ := h.do(t, "GET", "/api/v1/pods", "bdt_good"); code != 200 {
		t.Fatal(code)
	}
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	if ended, _ := h.cp.snapshot(); ended["conn-1"] != "gateway_stopped" {
		t.Fatalf("ended %v", ended)
	}
}
