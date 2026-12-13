// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package mtls provides mutual TLS between BastionOS components
// (EP-PLAT-04, ADR-0005).
//
// Every component holds a certificate issued by the internal CA (cert-manager,
// OpenBao PKI or the development script). Its identity is a SPIFFE ID in a URI
// SAN, e.g. spiffe://bastionos/controlplane or spiffe://bastionos/gateway/ssh.
// Peers are authorized by identity, not by host name: a gateway certificate
// can never be used to impersonate the control plane, whatever its DNS names.
//
// Certificates, keys and the CA bundle are files, re-read when they change,
// so that short-lived certificates rotate without a restart.
//
// Configuration:
//
//	BASTION_INTERNAL_TLS_CERT_FILE   PEM certificate (chain) of this component
//	BASTION_INTERNAL_TLS_KEY_FILE    PEM private key
//	BASTION_INTERNAL_TLS_CA_FILE     PEM bundle of the internal CA
//	BASTION_INTERNAL_TLS_TRUST_DOMAIN  SPIFFE trust domain (default "bastionos")
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

// Well-known component identities (path part of the SPIFFE ID).
const (
	ControlPlane = "controlplane"
	SSHGateway   = "gateway/ssh"
	DBGateway    = "gateway/db"
	// Module is a premium module, module/<id> (ADR-0075).
	Module = "module"
	// Entry is the relay entry (ADR-0043), which dials out to the access
	// relays and hands their users' connections to the gateways.
	Entry = "entry"
	// WebBrowser is the browser service of web sessions (ADR-0125), which
	// only the SSH gateway calls.
	WebBrowser = "web-browser"
)

// Config locates the certificate material.
type Config struct {
	CertFile, KeyFile, CAFile string
	TrustDomain               string
}

var trustDomainRE = regexp.MustCompile(`^[a-z0-9._-]{1,255}$`)

// Load reads the settings; nil when none of the files is configured.
func Load(l *config.Loader) *Config {
	c := &Config{
		CertFile:    l.String("INTERNAL_TLS_CERT_FILE", ""),
		KeyFile:     l.String("INTERNAL_TLS_KEY_FILE", ""),
		CAFile:      l.String("INTERNAL_TLS_CA_FILE", ""),
		TrustDomain: l.String("INTERNAL_TLS_TRUST_DOMAIN", "bastionos"),
	}
	if c.CertFile == "" && c.KeyFile == "" && c.CAFile == "" {
		return nil
	}
	if c.CertFile == "" || c.KeyFile == "" || c.CAFile == "" {
		l.Fail("BASTION_INTERNAL_TLS_CERT_FILE, _KEY_FILE and _CA_FILE must all be set")
	}
	if !trustDomainRE.MatchString(c.TrustDomain) {
		l.Fail("BASTION_INTERNAL_TLS_TRUST_DOMAIN: invalid trust domain")
	}
	return c
}

// ID returns the SPIFFE ID of a component path in the trust domain.
func (c *Config) ID(path string) string { return "spiffe://" + c.TrustDomain + "/" + path }

// Source serves the current certificate and CA pool, reloading the files
// when their modification time or size changes (checked at most every
// reloadEvery).
type Source struct {
	cfg *Config

	mu        sync.Mutex
	checked   time.Time
	stamp     string
	cert      *tls.Certificate
	roots     *x509.CertPool
	self      string
	notAfter  time.Time
	loadError error
}

var reloadEvery = 5 * time.Second

// NewSource loads the material once and fails if it is unusable.
func NewSource(cfg *Config) (*Source, error) {
	s := &Source{cfg: cfg}
	if err := s.reload(true); err != nil {
		return nil, err
	}
	return s, nil
}

func fileStamp(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, fi.ModTime().UnixNano(), fi.Size())
		} else {
			fmt.Fprintf(&b, "%s:missing;", p)
		}
	}
	return b.String()
}

func (s *Source) reload(force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && time.Since(s.checked) < reloadEvery {
		return s.loadError
	}
	s.checked = time.Now()
	stamp := fileStamp(s.cfg.CertFile, s.cfg.KeyFile, s.cfg.CAFile)
	if !force && stamp == s.stamp && s.cert != nil {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
	if err != nil {
		// Keep serving the previous material while files are being replaced.
		s.loadError = errors.New("mtls: cannot load certificate or key")
		if s.cert != nil {
			return nil
		}
		return s.loadError
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return errors.New("mtls: invalid certificate")
	}
	cert.Leaf = leaf
	self, err := spiffeID(leaf, s.cfg.TrustDomain)
	if err != nil {
		return fmt.Errorf("mtls: own certificate: %w", err)
	}
	pem, err := os.ReadFile(s.cfg.CAFile) // #nosec G304 -- path from operator configuration
	if err != nil {
		return errors.New("mtls: cannot read CA file")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("mtls: no certificate in CA file")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates(cert.Certificate),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("mtls: own certificate is not signed by the internal CA: %w", err)
	}
	s.cert, s.roots, s.self, s.notAfter, s.stamp, s.loadError = &cert, roots, self, leaf.NotAfter, stamp, nil
	return nil
}

func intermediates(chain [][]byte) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			pool.AddCert(c)
		}
	}
	return pool
}

func (s *Source) current() (*tls.Certificate, *x509.CertPool) {
	_ = s.reload(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cert, s.roots
}

// Self returns this component's SPIFFE ID.
func (s *Source) Self() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.self
}

// NotAfter returns the expiry of the current certificate.
func (s *Source) NotAfter() time.Time {
	_ = s.reload(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notAfter
}

// spiffeID extracts the single spiffe:// URI SAN of cert in trustDomain.
func spiffeID(cert *x509.Certificate, trustDomain string) (string, error) {
	var ids []*url.URL
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" {
			ids = append(ids, u)
		}
	}
	if len(ids) != 1 {
		return "", errors.New("certificate must have exactly one spiffe:// URI SAN")
	}
	u := ids[0]
	if u.Host != trustDomain || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return "", fmt.Errorf("SPIFFE ID %q is not in trust domain %q", u.String(), trustDomain)
	}
	if u.Path == "" || u.Path == "/" || strings.Contains(u.Path, "//") || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") {
		return "", fmt.Errorf("SPIFFE ID %q has an invalid path", u.String())
	}
	return u.String(), nil
}

// verifyPeer checks the peer chain against the current internal CA, the key
// usage, and that its SPIFFE ID is one of allowed (exact match, or a child
// path such as gateway/ssh/<instance>). It returns the peer ID.
func (s *Source) verifyPeer(cs tls.ConnectionState, usage x509.ExtKeyUsage, allowed []string) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("mtls: no peer certificate")
	}
	_, roots := s.current()
	leaf := cs.PeerCertificates[0]
	pool := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return "", fmt.Errorf("mtls: peer certificate rejected: %w", err)
	}
	id, err := spiffeID(leaf, s.cfg.TrustDomain)
	if err != nil {
		return "", fmt.Errorf("mtls: peer: %w", err)
	}
	for _, a := range allowed {
		want := s.cfg.ID(a)
		if id == want || strings.HasPrefix(id, want+"/") {
			return id, nil
		}
	}
	return "", fmt.Errorf("mtls: peer %s is not allowed here", id)
}

// ServerConfig returns a TLS 1.3 server configuration that requires a client
// certificate from the internal CA whose identity is in allowed.
func (s *Source) ServerConfig(allowed ...string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, // chain and identity verified below with the current CA
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, _ := s.current()
			return cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := s.verifyPeer(cs, x509.ExtKeyUsageClientAuth, allowed)
			return err
		},
	}
}

// ClientConfig returns a TLS 1.3 client configuration presenting this
// component's certificate and accepting only a server whose identity is
// server. Host names are not used for authorization.
func (s *Source) ClientConfig(server string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The standard verification (fixed roots + host name) is replaced by
		// VerifyConnection: chain against the current internal CA plus the
		// exact SPIFFE ID, the SPIFFE model. Not an unverified connection.
		InsecureSkipVerify: true, // #nosec G402 -- verified in VerifyConnection
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, _ := s.current()
			return cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := s.verifyPeer(cs, x509.ExtKeyUsageServerAuth, []string{server})
			if err == nil && id != s.cfg.ID(server) {
				err = fmt.Errorf("mtls: server %s is not %s", id, s.cfg.ID(server))
			}
			return err
		},
	}
}

// PeerClientConfig returns a TLS 1.3 client configuration presenting this
// component's certificate and accepting a server whose identity is kind or
// one of its instances (kind/<instance>): replicas of one component
// talking to each other. It speaks HTTP/1.1, for WebSockets.
func (s *Source) PeerClientConfig(kind string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		// Verified in VerifyConnection, as in ClientConfig.
		InsecureSkipVerify: true, // #nosec G402 -- verified in VerifyConnection
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, _ := s.current()
			return cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := s.verifyPeer(cs, x509.ExtKeyUsageServerAuth, []string{kind})
			return err
		},
	}
}

// PeerID returns the verified SPIFFE ID of the client of an mTLS request
// served with ServerConfig, or "".
func PeerID(cs *tls.ConnectionState) string {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return ""
	}
	for _, u := range cs.PeerCertificates[0].URIs {
		if u.Scheme == "spiffe" {
			return u.String()
		}
	}
	return ""
}
