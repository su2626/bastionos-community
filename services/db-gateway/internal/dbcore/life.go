// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// Unwrapper opens a credential wrapped for this gateway (openbao.Client).
type Unwrapper interface {
	UnwrapKV(ctx context.Context, w openbao.WrappedSecret) (map[string]string, error)
}

// CertificateUnwrapper also opens a client certificate wrapped for this
// gateway (openbao.Client, ADR-0090).
type CertificateUnwrapper interface {
	UnwrapCertificate(ctx context.Context, w openbao.WrappedCertificate) (openbao.ClientCertificate, error)
}

// CredentialCertificate is the credential type of an account that signs
// in with a client certificate issued for each connection (ADR-0090).
const CredentialCertificate = "certificate"

// Credentials are what the gateway signs in to a server with.
type Credentials struct {
	// Password is "" for a certificate account without one.
	Password string
	// Certificate is the client certificate of a certificate account, nil
	// otherwise.
	Certificate *openbao.ClientCertificate
}

// ErrCertificateNeedsVerifiedServer refuses a certificate account while
// the gateway does not verify the server (ADR-0090).
var ErrCertificateNeedsVerifiedServer = errors.New("a certificate account needs a verified server: set the protocol's server TLS to verify-full")

// Credentials unwraps the credentials of g: the password of a password
// account; the client certificate of a certificate account, with its
// password if it has one. A certificate account needs the upstream in
// verify-full: its certificate would sign in to whatever answers.
func (u Upstream) Credentials(ctx context.Context, v Unwrapper, g Grant) (Credentials, error) {
	if g.CredentialType != CredentialCertificate {
		p, err := Password(ctx, v, g)
		return Credentials{Password: p}, err
	}
	if u.Mode != UpstreamVerifyFull {
		return Credentials{}, ErrCertificateNeedsVerifiedServer
	}
	if g.ClientCertificate == nil {
		return Credentials{}, errors.New("the grant holds no client certificate")
	}
	// Issued by the database's own authority (ADR-0091), which its server
	// alone trusts.
	if g.AssetID == "" || g.ClientCertificate.Issuer != openbao.AssetIssuer(g.AssetID) {
		return Credentials{}, errors.New("the client certificate is not from the database's authority")
	}
	cu, ok := v.(CertificateUnwrapper)
	if !ok {
		return Credentials{}, errors.New("client certificates cannot be unwrapped here")
	}
	cert, err := cu.UnwrapCertificate(ctx, *g.ClientCertificate)
	if err != nil {
		return Credentials{}, err
	}
	if cert.TLS.Leaf == nil || cert.TLS.Leaf.Subject.CommonName != g.Username {
		return Credentials{}, errors.New("the client certificate is not for the account")
	}
	// The subject names the organization, which servers check (PT-07).
	if cert.TLS.Leaf.Subject.SerialNumber != g.OrgID {
		return Credentials{}, errors.New("the client certificate is not for the account's organization")
	}
	c := Credentials{Certificate: &cert}
	if g.Credential.Token != "" {
		secret, err := v.UnwrapKV(ctx, g.Credential)
		if err != nil {
			return Credentials{}, err
		}
		c.Password = secret["password"]
	}
	return c, nil
}

// TLSConfigWith is TLSConfig presenting c's client certificate, if any.
func (u Upstream) TLSConfigWith(host string, c Credentials) (*tls.Config, Link) {
	cfg, link := u.TLSConfig(host)
	if c.Certificate != nil {
		cert := c.Certificate.TLS
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
	}
	return cfg, link
}

// Password unwraps the account's password of g.
func Password(ctx context.Context, v Unwrapper, g Grant) (string, error) {
	if g.CredentialType != "password" {
		return "", errors.New("only password credentials are supported for databases")
	}
	secret, err := v.UnwrapKV(ctx, g.Credential)
	if err != nil {
		return "", err
	}
	if secret["password"] == "" {
		return "", errors.New("the credential holds no password")
	}
	return secret["password"], nil
}

// Modes of the link to database servers, named after libpq's sslmode.
const (
	// UpstreamPrefer uses TLS when the server offers it, without verifying
	// its certificate (the default, as libpq's prefer).
	UpstreamPrefer = "prefer"
	// UpstreamRequire refuses a server without TLS; its certificate is not
	// verified.
	UpstreamRequire = "require"
	// UpstreamVerifyFull refuses a server without TLS or whose certificate
	// does not chain to Roots for the asset's address.
	UpstreamVerifyFull = "verify-full"
)

// Upstream says how the gateway protects its link to database servers.
type Upstream struct {
	Mode string // UpstreamPrefer when empty
	// Roots verifies servers' certificates in verify-full; nil uses the
	// system's roots.
	Roots *x509.CertPool
}

// Link is what protects a connection to a server.
type Link int

// Links, from the weakest.
const (
	LinkPlain     Link = iota // no TLS
	LinkEncrypted             // TLS, certificate not verified
	LinkVerified              // TLS, certificate verified
)

// ErrUpstreamTLS refuses a server without TLS when the mode requires it.
var ErrUpstreamTLS = errors.New("the database server offers no TLS, which the gateway requires")

// RequiresTLS says whether a server without TLS is refused.
func (u Upstream) RequiresTLS() bool {
	return u.Mode != "" && u.Mode != UpstreamPrefer
}

// TLSConfig is the client configuration for a server at host, and what
// the link will be once the handshake succeeds.
func (u Upstream) TLSConfig(host string) (*tls.Config, Link) {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: u.Roots}
	if u.Mode == UpstreamVerifyFull {
		return cfg, LinkVerified
	}
	cfg.InsecureSkipVerify = true // #nosec G402 -- prefer and require do not verify, as libpq's; verify-full does (ADR-0032)
	return cfg, LinkEncrypted
}

// Reasons a connection ends with.
const (
	ReasonTerminated       = "terminated"
	ReasonControlPlaneLost = "control_plane_lost"
	ReasonExpired          = "expired"
)

// MaxStatementLen is the longest statement text a command record holds.
const MaxStatementLen = 4096

// Clip cuts a statement to what a command record holds: valid UTF-8, no
// NUL, at most MaxStatementLen bytes.
func Clip(q string) (string, bool) {
	q = strings.ToValidUTF8(strings.ReplaceAll(q, "\x00", ""), "�")
	if len(q) <= MaxStatementLen {
		return q, false
	}
	cut := MaxStatementLen
	for cut > 0 && !utf8.RuneStart(q[cut]) {
		cut--
	}
	return q[:cut], true
}

// Statement is the command record of statement text q in dialect d:
// clipped, then redacted.
func Statement(q string, d Dialect) CommandItem {
	item := CommandItem{ID: uuid.Must(uuid.NewV7()).String(), Channel: 1, Source: "sql", StartedAt: time.Now().UTC()}
	item.Command, item.Truncated = Clip(q)
	if d == Kubernetes {
		// A Kubernetes request reads like a command line, an exec's
		// command is one: the shell redactions of SSH apply (ADR-0072).
		item.Source = "kubernetes"
		item.Command, item.Redacted = cmdpolicy.Redact(item.Command)
		return item
	}
	item.Command, item.Redacted = RedactStatement(item.Command, d)
	return item
}

// Life reports a connection's life to the control plane: statements,
// heartbeats and its end.
type Life struct {
	CP  ControlPlane
	Log *slog.Logger
	// Protocol names the protocol in log messages ("postgresql", "mysql").
	Protocol string
	// HeartbeatInterval is how often an open connection is reported to the
	// control plane, which answers whether to terminate it (default 5s).
	HeartbeatInterval time.Duration
	// ControlPlaneLossLimit is how long an open connection survives without
	// any heartbeat answered before the gateway ends it; zero never does.
	ControlPlaneLossLimit time.Duration
	// ReportPatience is how long the end of a connection is retried while
	// the control plane cannot record it (15 minutes when 0, ADR-0039).
	ReportPatience time.Duration
	// RecordDelays are the waits between attempts to record a statement
	// (recordDelays when nil; tests shorten them).
	RecordDelays []time.Duration
	// retry is the first wait between background attempts to record an
	// end (5 s when 0; tests shorten it).
	retry time.Duration
}

// recordDelays are the waits between the attempts to record a statement:
// three attempts in about a second, as for SSH command lines (ADR-0025).
var recordDelays = []time.Duration{200 * time.Millisecond, 800 * time.Millisecond}

// Record reports one statement before it is sent to the server, and
// reports whether it was recorded. A statement that cannot be recorded is
// refused, never sent (fail closed, ADR-0025, ADR-0049).
func (l *Life) Record(g Grant, it CommandItem) bool {
	var err error
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = l.CP.Commands(ctx, g, []CommandItem{it})
		cancel()
		if err == nil {
			return true
		}
		if attempt == len(l.recordDelays()) || !transient(err) {
			break
		}
		time.Sleep(l.recordDelays()[attempt])
	}
	l.Log.Warn("statement not recorded: refused", "connection_id", g.ID, "statement_id", it.ID, "error", err.Error())
	return false
}

func (l *Life) recordDelays() []time.Duration {
	if l.RecordDelays != nil {
		return l.RecordDelays
	}
	return recordDelays
}

// NotRecorded is what a client is told of a statement that could not be
// recorded.
const NotRecorded = "statement refused: BastionOS could not record it and runs no unrecorded statement; retry later"

// Heartbeat reports the open connection until ctx ends; it sends a reason
// on done when the connection must end.
func (l *Life) Heartbeat(ctx context.Context, g Grant, done chan<- string) {
	interval := l.HeartbeatInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	lastAnswer := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		terminate, err := l.CP.Heartbeat(rctx, g)
		cancel()
		reason := ReasonTerminated
		switch {
		case err == nil && !terminate:
			lastAnswer = time.Now()
			continue
		case err != nil && Code(err) != "CONNECTION_STATE":
			if ctx.Err() != nil {
				return
			}
			lost := time.Since(lastAnswer)
			// The installation setting last heard from the control plane
			// (ADR-0047), the gateway's own until one was.
			limit := l.ControlPlaneLossLimit
			if h, ok := l.CP.(interface {
				LossLimit(fallback time.Duration) time.Duration
			}); ok {
				limit = h.LossLimit(limit)
			}
			if limit <= 0 || lost < limit {
				l.Log.Warn(l.Protocol+" connection heartbeat failed", "connection_id", g.ID, "error", err.Error())
				continue
			}
			reason = ReasonControlPlaneLost
		}
		select {
		case done <- reason:
		default:
		}
		return
	}
}

// End records the end of the connection. While the control plane cannot
// record it, it is retried in the background for ReportPatience, as the
// SSH gateway does (ADR-0039); before, the database gateway relied on the
// control plane's sweep of lost connections.
func (l *Life) End(g Grant, failed bool, reason string) {
	try := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return l.CP.End(ctx, g, failed, reason)
	}
	err := try()
	if err == nil {
		return
	}
	l.Log.Warn("could not record the end of a connection", "connection_id", g.ID, "error", err.Error())
	if !transient(err) {
		return
	}
	patience := l.ReportPatience
	if patience <= 0 {
		patience = 15 * time.Minute
	}
	first := l.retry
	if first <= 0 {
		first = 5 * time.Second
	}
	go func() {
		deadline := time.Now().Add(patience)
		delay := first
		for time.Now().Add(delay).Before(deadline) {
			time.Sleep(delay)
			delay = min(2*delay, 30*time.Second)
			err := try()
			if err == nil {
				l.Log.Info("the end of a connection was recorded late", "connection_id", g.ID, "reason", reason)
				return
			}
			if !transient(err) {
				break
			}
		}
		l.Log.Error("the end of a connection was never recorded", "connection_id", g.ID, "reason", reason)
	}()
}

// Transient reports whether err may pass: the control plane could not be
// reached, or failed (5xx). An answer that refuses the request is final.
func Transient(err error) bool { return transient(err) }

// transient is Transient.
func transient(err error) bool {
	var e *APIError
	if errors.As(err, &e) {
		return e.Status >= 500
	}
	return err != nil
}

// RemoteAddr is the client's address without its port.
func RemoteAddr(c net.Conn) string {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return host
}
