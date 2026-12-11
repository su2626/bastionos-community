// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package kube relays Kubernetes clients, such as kubectl, through the
// database gateway (ADR-0072): TLS from the client, a connection token as
// the bearer token of a kubeconfig whose server path names the target,
// the account's token from OpenBao to the API server, each request
// recorded and checked against command policies before the cluster sees
// it.
package kube

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Server accepts Kubernetes clients.
type Server struct {
	CP    dbcore.ControlPlane
	Vault dbcore.Unwrapper
	// TLS is the gateway's certificate for clients; it is mandatory.
	TLS *tls.Config
	Log *slog.Logger
	// Dial connects to an API server (net.Dialer by default; tests
	// replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Roots verifies API servers whose account gives no authority; nil
	// uses the system's roots.
	Roots *x509.CertPool
	// HeartbeatInterval is how often an open connection is reported to the
	// control plane (default 5s).
	HeartbeatInterval time.Duration
	// ControlPlaneLossLimit is how long an open connection survives without
	// any heartbeat answered before the gateway ends it; zero never does.
	ControlPlaneLossLimit time.Duration
	// Idle is how long a connection without a request stays open (5
	// minutes when 0).
	Idle time.Duration
	// Recorder records the streams of exec and attach (ADR-0084); nil
	// relays them unrecorded, their command recorded.
	Recorder Recorder

	mu       sync.Mutex
	sessions map[key]*session
	refused  map[key]refusal
	stopping bool
	wg       sync.WaitGroup
}

// Limits of the gateway's state.
const (
	// maxSessions is the most connections open at once; a client beyond
	// it is told to retry.
	maxSessions = 10000
	// refusalMemory is how long a refused token is answered without asking
	// the control plane again: kubectl and controllers retry at once.
	refusalMemory = 10 * time.Second
	// targetPrefix starts the path of every request (ADR-0072).
	targetPrefix = "/clusters/"
)

// key names a connection: the hash of its token, the client's address
// and the target.
type key struct {
	token  [32]byte
	client string
	target string
}

// refusal is a remembered answer to a token that was refused.
type refusal struct {
	until  time.Time
	status int
	msg    string
}

// What clients are told. Refusals never say why access was refused.
const (
	msgUsage       = "Use the kubeconfig downloaded from the BastionOS console: its server path names the cluster account."
	msgToken       = "The connection token is not valid for this cluster account: get a kubeconfig from the BastionOS console."
	msgDenied      = "Access denied by BastionOS."
	msgUnavailable = "BastionOS cannot reach the cluster now. Try again later."
	msgImpersonate = "Impersonation is not available through BastionOS."
	msgBusy        = "BastionOS holds too many cluster connections. Try again later."
	msgCredential  = "BastionOS has no token for this cluster account." // #nosec G101 -- a message, not a credential
)

// Serve accepts clients on ln until ctx ends, then waits for open
// requests to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg := s.TLS.Clone()
	// Upgraded requests (exec, attach) need HTTP/1.1.
	cfg.NextProtos = []string{"http/1.1"}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err := srv.Serve(tls.NewListener(ln, cfg))
	if errors.Is(err, drain.ErrDraining) || errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		// Requests in progress, watches and exec streams among them, go on
		// until they end or the service stops; idle connections close.
		_ = srv.Shutdown(ctx)
		s.closeAll("gateway_stopped")
		s.wg.Wait()
		return nil
	}
	return err
}

// ServeHTTP serves one request of a client.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target, apiPath, ok := splitPath(r.URL.EscapedPath())
	if !ok {
		status(w, http.StatusNotFound, "NotFound", msgUsage)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(token, "bdt_") {
		status(w, http.StatusUnauthorized, "Unauthorized", msgUsage)
		return
	}
	for h := range r.Header {
		if strings.HasPrefix(strings.ToLower(h), "impersonate-") {
			status(w, http.StatusForbidden, "Forbidden", msgImpersonate)
			return
		}
	}
	unescaped, err := url.PathUnescape(apiPath)
	if err != nil {
		status(w, http.StatusBadRequest, "BadRequest", "The request path could not be read by BastionOS.")
		return
	}
	req := describe(r.Method, unescaped, r.URL.Query())
	if req.refused != "" {
		status(w, http.StatusForbidden, "Forbidden", req.refused)
		return
	}
	client := clientAddr(r.RemoteAddr)
	sess, code, msg := s.session(r.Context(), key{token: sha256.Sum256([]byte(token)), client: client, target: target}, token, target, client)
	if sess == nil {
		status(w, code, reasonOf(code), msg)
		return
	}
	defer sess.done()

	// Recorded before the cluster sees it: a request that cannot be
	// recorded is refused (ADR-0049).
	item, v := sess.policies.Check(req.text)
	switch {
	case !sess.life.Record(sess.grant, item):
		status(w, http.StatusServiceUnavailable, "ServiceUnavailable", dbcore.NotRecorded)
		return
	case cmdpolicy.Refuses(v.Action()):
		status(w, http.StatusForbidden, "Forbidden", dbcore.Refusal(v.Rule.Name))
		return
	}
	// The request ends with its connection: an administrator's
	// termination closes a watch or an exec at once.
	rctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if req.stream && s.Recorder != nil {
		t, code, msg := sess.record(r, item.Command)
		if t == nil {
			status(w, code, reasonOf(code), msg)
			return
		}
		defer t.finish()
		rctx = context.WithValue(rctx, tapKey{}, t)
	}
	stopAfter := context.AfterFunc(sess.ctx, cancel)
	defer stopAfter()
	out := r.WithContext(rctx)
	out.URL = &url.URL{Path: unescaped, RawPath: apiPath, RawQuery: r.URL.RawQuery}
	sess.proxy.ServeHTTP(w, out)
}

// splitPath cuts an escaped request path into its target, unescaped, and
// the API path, escaped.
func splitPath(p string) (target, rest string, ok bool) {
	after, ok := strings.CutPrefix(p, targetPrefix)
	if !ok {
		return "", "", false
	}
	seg, rest, _ := strings.Cut(after, "/")
	target, err := url.PathUnescape(seg)
	if err != nil || !strings.Contains(target, "#") || !strings.Contains(target, "@") || len(target) > 512 {
		return "", "", false
	}
	return target, "/" + rest, true
}

// clientAddr is the client's address without its port.
func clientAddr(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return host
}

// status answers a request with a Kubernetes Status, as the API server
// does, so that kubectl shows its message.
func status(w http.ResponseWriter, code int, reason, msg string) {
	b, _ := json.Marshal(map[string]any{
		"kind": "Status", "apiVersion": "v1", "metadata": map[string]any{},
		"status": "Failure", "message": msg, "reason": reason, "code": code,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if code == http.StatusServiceUnavailable || code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func reasonOf(code int) string {
	switch code {
	case http.StatusUnauthorized:
		return "Unauthorized"
	case http.StatusForbidden:
		return "Forbidden"
	case http.StatusNotFound:
		return "NotFound"
	case http.StatusTooManyRequests:
		return "TooManyRequests"
	case http.StatusBadGateway:
		return "InternalError"
	}
	return "ServiceUnavailable"
}

// session is an open connection: the run of requests of a token from an
// address (ADR-0072).
type session struct {
	s        *Server
	k        key
	grant    dbcore.Grant
	life     *dbcore.Life
	policies *dbcore.Policies
	proxy    *httputil.ReverseProxy
	// ctx ends with the connection; cancel ends it.
	ctx    context.Context
	cancel context.CancelFunc
	// ready is closed once the connection is open, or refused (err).
	ready  chan struct{}
	status int
	msg    string

	mu     sync.Mutex
	active int
	last   time.Time
	ended  bool
	reason string
	// streams counts the recorded streams: each is a channel of the
	// connection's recordings.
	streams int
}

// msgStreamNotRecorded is what a client is told of a stream whose
// recording cannot start.
const msgStreamNotRecorded = "BastionOS could not record this stream and runs none unrecorded; retry later."

// record begins the recording of a stream of the connection, or returns
// the status and message to refuse it with.
func (sess *session) record(r *http.Request, command string) (*tap, int, string) {
	if !streamOffer(r.Header) {
		return nil, http.StatusBadRequest, msgStreamProtocol
	}
	sess.mu.Lock()
	if sess.streams >= maxStreams {
		sess.mu.Unlock()
		return nil, http.StatusServiceUnavailable, msgStreamLimit
	}
	sess.streams++
	channel := sess.streams
	sess.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	rec, err := sess.s.Recorder.Begin(ctx, sess.grant.OrgID, sess.grant.ID, channel, "")
	if err != nil {
		sess.s.Log.Warn("kubernetes stream refused: its recording cannot start", "connection_id", sess.grant.ID, "error", err.Error())
		return nil, http.StatusServiceUnavailable, msgStreamNotRecorded
	}
	return &tap{rec: rec, command: command}, 0, ""
}

// session returns the open connection of k, opening it when there is
// none; otherwise the status and message to answer with. The caller
// releases a returned connection when its request ends.
func (s *Server) session(ctx context.Context, k key, token, target, client string) (*session, int, string) {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return nil, http.StatusServiceUnavailable, msgUnavailable
	}
	if s.sessions == nil {
		s.sessions = map[key]*session{}
		s.refused = map[key]refusal{}
	}
	if r, ok := s.refused[k]; ok {
		if time.Now().Before(r.until) {
			s.mu.Unlock()
			return nil, r.status, r.msg
		}
		delete(s.refused, k)
	}
	sess, ok := s.sessions[k]
	if !ok {
		if len(s.sessions) >= maxSessions {
			s.mu.Unlock()
			return nil, http.StatusTooManyRequests, msgBusy
		}
		sess = &session{s: s, k: k, ready: make(chan struct{})}
		s.sessions[k] = sess
		s.wg.Add(1)
		// The connection outlives the request that opens it.
		go s.open(sess, token, target, client) // #nosec G118 -- held until idle, ended or terminated
	}
	s.mu.Unlock()
	select {
	case <-sess.ready:
	case <-ctx.Done():
		return nil, http.StatusServiceUnavailable, msgUnavailable
	}
	if sess.status != 0 {
		return nil, sess.status, sess.msg
	}
	if !sess.acquire() {
		// It ended between the lookup and now: the next request opens a
		// new one.
		return nil, http.StatusServiceUnavailable, msgUnavailable
	}
	return sess, 0, ""
}

// acquire counts a request of the connection; false once it has ended.
func (sess *session) acquire() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.ended {
		return false
	}
	sess.active++
	sess.last = time.Now()
	return true
}

// done ends a request of the connection.
func (sess *session) done() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.active--
	sess.last = time.Now()
}

// refuse ends an opening that failed: the requests waiting for it are
// answered with code and msg, and so are the next ones of a refused token
// for a while.
func (s *Server) refuse(sess *session, code int, msg string, remember bool) {
	s.mu.Lock()
	delete(s.sessions, sess.k)
	if remember {
		if len(s.refused) >= maxSessions {
			now := time.Now()
			for k, r := range s.refused {
				if now.After(r.until) {
					delete(s.refused, k)
				}
			}
		}
		if len(s.refused) < maxSessions {
			s.refused[sess.k] = refusal{until: time.Now().Add(refusalMemory), status: code, msg: msg}
		}
	}
	s.mu.Unlock()
	sess.status, sess.msg = code, msg
	close(sess.ready)
}

// open decides, then opens, a connection, and holds it until it ends.
func (s *Server) open(sess *session, token, target, client string) {
	defer s.wg.Done()
	ctx := context.Background()
	g, err := s.CP.Database(ctx, token, target, client)
	if err != nil {
		switch dbcore.Code(err) {
		case "UNAUTHENTICATED":
			s.refuse(sess, http.StatusUnauthorized, msgToken, true)
		case "ACCESS_DENIED", "TARGET_NOT_FOUND":
			s.refuse(sess, http.StatusForbidden, dbcore.Denied(err, msgDenied), true)
		default:
			s.Log.Warn("kubernetes connection not decided", "client_address", client, "error", err.Error())
			s.refuse(sess, http.StatusServiceUnavailable, msgUnavailable, false)
		}
		return
	}
	log := s.Log.With("connection_id", g.ID, "client_address", client)
	life := &dbcore.Life{CP: s.CP, Log: s.Log, Protocol: "kubernetes", HeartbeatInterval: s.HeartbeatInterval,
		ControlPlaneLossLimit: s.ControlPlaneLossLimit}
	if g.CredentialType != "token" {
		log.Warn("kubernetes connection refused: the account has no token", "credential_type", g.CredentialType)
		s.refuse(sess, http.StatusServiceUnavailable, msgCredential, false)
		life.End(g, true, "credential_type")
		return
	}
	policies, err := dbcore.NewPolicies(g, dbcore.Kubernetes)
	if err != nil {
		log.Warn("kubernetes connection refused: its command policies do not compile", "error", err.Error())
		s.refuse(sess, http.StatusServiceUnavailable, msgUnavailable, false)
		life.End(g, true, "command_policy_invalid")
		return
	}
	transport, err := s.transport(ctx, g)
	if err != nil {
		log.Warn("kubernetes connection refused: no usable token", "error", err.Error())
		s.refuse(sess, http.StatusServiceUnavailable, msgUnavailable, false)
		life.End(g, true, "server_unreachable")
		return
	}
	defer transport.CloseIdleConnections()
	if err := s.CP.Start(ctx, g); err != nil {
		log.Warn("kubernetes connection not started", "error", err.Error())
		s.refuse(sess, http.StatusServiceUnavailable, msgUnavailable, false)
		life.End(g, true, "control_plane_refused")
		return
	}
	log.Info("kubernetes session open", "asset", g.AssetName, "account", g.Username)
	sctx, cancel := context.WithDeadline(context.Background(), g.ExpiresAt)
	defer cancel()
	sess.grant, sess.life, sess.policies, sess.ctx, sess.cancel = g, life, policies, sctx, cancel
	sess.last = time.Now()
	sess.proxy = s.proxy(g, transport.Transport, transport.token, log)
	close(sess.ready)

	done := make(chan string, 2)
	go life.Heartbeat(sctx, g, done)
	idle := s.Idle
	if idle <= 0 {
		idle = 5 * time.Minute
	}
	tick := time.NewTicker(min(idle/5, 30*time.Second))
	defer tick.Stop()
	var reason string
	for reason == "" {
		select {
		case reason = <-done:
		case <-sctx.Done():
			reason = sess.stopReason()
		case <-tick.C:
			sess.mu.Lock()
			if sess.active == 0 && time.Since(sess.last) >= idle {
				reason = "idle"
			}
			sess.mu.Unlock()
		}
	}
	s.mu.Lock()
	if s.sessions[sess.k] == sess {
		delete(s.sessions, sess.k)
	}
	s.mu.Unlock()
	sess.mu.Lock()
	sess.ended = true
	sess.mu.Unlock()
	cancel()
	failed := reason != "idle"
	life.End(g, failed, reason)
	log.Info("kubernetes session closed", "reason", reason)
}

// stopReason is why a connection's context ended.
func (sess *session) stopReason() string {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.reason != "" {
		return sess.reason
	}
	return dbcore.ReasonExpired
}

// closeAll ends every open connection, with reason.
func (s *Server) closeAll(reason string) {
	s.mu.Lock()
	s.stopping = true
	open := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		open = append(open, sess)
	}
	s.mu.Unlock()
	for _, sess := range open {
		<-sess.ready
		if sess.cancel == nil {
			continue
		}
		sess.mu.Lock()
		if sess.reason == "" {
			sess.reason = reason
		}
		sess.mu.Unlock()
		sess.cancel()
	}
}

// upstream is the link to one API server, with the account's token.
type upstream struct {
	*http.Transport
	token string
}

// transport unwraps the account's token and builds the link to the API
// server, which is always verified (ADR-0072).
func (s *Server) transport(ctx context.Context, g dbcore.Grant) (*upstream, error) {
	uctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	secret, err := s.Vault.UnwrapKV(uctx, g.Credential)
	if err != nil {
		return nil, err
	}
	token := secret["token"]
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("the credential holds no token")
	}
	roots := s.Roots
	if ca := secret["ca_certificate"]; ca != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("the credential's authority holds no certificate")
		}
	}
	host := strings.Trim(g.Address, "[]")
	dial := s.Dial
	if dial == nil {
		dial = targetguard.DialContext
	}
	t := &http.Transport{
		DialContext:           dial,
		TLSClientConfig:       &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0, // watches and logs answer late
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   16,
		// The API server's upgrades (exec, attach) need HTTP/1.1.
		ForceAttemptHTTP2: false,
	}
	return &upstream{Transport: t, token: token}, nil
}

// proxy relays a connection's requests to its API server with the
// account's token in place of the client's credentials.
func (s *Server) proxy(g dbcore.Grant, t http.RoundTripper, token string, log *slog.Logger) *httputil.ReverseProxy {
	host := net.JoinHostPort(strings.Trim(g.Address, "[]"), strconv.Itoa(g.Port))
	return &httputil.ReverseProxy{
		Transport:     t,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = host
			// The client's credentials never reach the cluster.
			for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
				pr.Out.Header.Del(h)
			}
			for h := range pr.Out.Header {
				if l := strings.ToLower(h); strings.HasPrefix(l, "impersonate-") || strings.HasPrefix(l, "x-remote-") {
					pr.Out.Header.Del(h)
				}
			}
			pr.Out.Header.Set("Authorization", "Bearer "+token)
		},
		// A stream that is recorded is read as it passes (ADR-0084).
		ModifyResponse: func(resp *http.Response) error {
			if t, ok := resp.Request.Context().Value(tapKey{}).(*tap); ok {
				return t.upgraded(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				return
			}
			log.Warn("kubernetes request failed", "error", err.Error())
			status(w, http.StatusBadGateway, "InternalError", msgUnavailable)
		},
	}
}
