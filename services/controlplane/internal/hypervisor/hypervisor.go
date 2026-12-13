// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package hypervisor reads the virtual machines and containers of a
// Proxmox VE cluster or of VMware vSphere (vCenter or a standalone ESXi
// host) once, for an administrator who imports them as assets (ADR-0121).
// Nothing is kept: the credential serves the one request that carries it.
//
// The URL is an administrator's, so the HTTP client is careful: TLS
// verified against the system's roots and the certificates given, or
// pinned to the one certificate the administrator accepted (never
// skipped); no redirect (the credential stays with the host given); no
// proxy of the environment; every connection through the target guard
// (ADR-0119), which refuses the loopback, link-local (cloud metadata),
// multicast and unspecified addresses and the services of the stack;
// bounded answers; failures reported as codes, never as the answer.
package hypervisor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// Kinds of hypervisors.
const (
	Proxmox = "proxmox"
	VMware  = "vmware"
)

// MaxMachines is the most machines a reading returns.
const MaxMachines = 5000

// Config is how to reach a hypervisor.
type Config struct {
	Kind string
	// URL is https://host[:port] of the Proxmox VE API (port 8006) or of
	// vCenter or ESXi.
	URL string
	// CAPEM holds certificates trusted for this hypervisor, beside the
	// system's roots.
	CAPEM string
	// Fingerprint, when set, is the SHA-256 of the one certificate the
	// hypervisor may present (hex, colons allowed): the administrator
	// checked and accepted it. The chain and the name are then not checked.
	Fingerprint string
	// Username is Proxmox's token ID (user@realm!name) or vSphere's user;
	// Secret the token's secret or the user's password.
	Username string
	Secret   string
}

// Machine is a virtual machine or a container.
type Machine struct {
	// Key identifies it for good: the hypervisor's identity and the
	// machine's (proxmox/<cluster>/qemu/101, vmware/<instance>/<uuid>).
	Key  string
	Name string
	// Address is the one to import, empty when the hypervisor knows none.
	Address  string
	Platform string // a core platform: linux, windows, unix, network, macos
	// Type is vm or container.
	Type string
	// Power as the hypervisor says it: running, stopped, poweredOn...
	Power       string
	Host        string // the Proxmox node; empty for vSphere
	Description string
}

// Error is a failure to read a hypervisor, as a code shown to the
// administrator.
type Error struct {
	Code string
	// Certificate is the one presented, when the code is CodeTLS and it
	// could be read: the administrator may check and accept it.
	Certificate *Certificate
	err         error
}

func (e *Error) Error() string {
	if e.err != nil {
		return "hypervisor: " + e.Code + ": " + e.err.Error()
	}
	return "hypervisor: " + e.Code
}

func (e *Error) Unwrap() error { return e.err }

// Codes of Error.
const (
	CodeInvalid      = "HYPERVISOR_INVALID"
	CodeUnreachable  = "HYPERVISOR_UNREACHABLE"
	CodeTLS          = "HYPERVISOR_TLS_FAILED"
	CodeUnauthorized = "HYPERVISOR_UNAUTHORIZED"
	CodeBadResponse  = "HYPERVISOR_BAD_RESPONSE"
	CodeTooMany      = "HYPERVISOR_TOO_MANY_MACHINES"
	CodeForbidden    = "HYPERVISOR_ADDRESS_FORBIDDEN"
)

func fail(code string, err error) error { return &Error{Code: code, err: err} }

// Certificate is what the administrator sees of a certificate not
// trusted, to accept it.
type Certificate struct {
	Fingerprint string // SHA-256, upper-case hex pairs joined by colons
	Subject     string
	Issuer      string
	NotAfter    time.Time
	// Names are its DNS names and IP addresses.
	Names []string
}

// Reader reads hypervisors.
type Reader struct {
	// Dial connects; nil is the target guard installed for the process.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowHTTP accepts http:// URLs (tests).
	AllowHTTP bool
	// Timeout bounds a whole reading; zero is two minutes.
	Timeout time.Duration
}

// CheckURL tells whether u may be a hypervisor's URL: https (http when
// allowed), a host, no user, query or fragment, no path but "/" or the
// vSphere SDK's "/sdk".
func (r *Reader) CheckURL(u string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Host == "" || p.User != nil || p.RawQuery != "" || p.ForceQuery || p.Fragment != "" || p.Opaque != "" {
		return false
	}
	if path := strings.TrimSuffix(p.Path, "/"); path != "" && path != "/sdk" {
		return false
	}
	return p.Scheme == "https" || (r.AllowHTTP && p.Scheme == "http")
}

// Host is the host[:port] of u, for the audit and the keys.
func Host(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil {
		return ""
	}
	return strings.ToLower(p.Host)
}

// NormalizeFingerprint returns the fingerprint as 64 lower-case hex
// digits, false when it is not a SHA-256.
func NormalizeFingerprint(f string) (string, bool) {
	f = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(f)))
	if b, err := hex.DecodeString(f); err != nil || len(b) != sha256.Size {
		return "", false
	}
	return f, true
}

// CheckCA tells whether pem is empty or holds certificates.
func CheckCA(pem string) bool {
	if strings.TrimSpace(pem) == "" {
		return true
	}
	return x509.NewCertPool().AppendCertsFromPEM([]byte(pem))
}

// List reads the machines of a hypervisor: templates are left out.
func (r *Reader) List(ctx context.Context, cfg Config) ([]Machine, error) {
	if cfg.Kind != Proxmox && cfg.Kind != VMware {
		return nil, fail(CodeInvalid, errors.New("unknown kind"))
	}
	if !r.CheckURL(cfg.URL) || cfg.Username == "" || cfg.Secret == "" {
		return nil, fail(CodeInvalid, errors.New("invalid URL or credential"))
	}
	pin := ""
	if cfg.Fingerprint != "" {
		var ok bool
		if pin, ok = NormalizeFingerprint(cfg.Fingerprint); !ok {
			return nil, fail(CodeInvalid, errors.New("invalid fingerprint"))
		}
	}
	if !CheckCA(cfg.CAPEM) {
		return nil, fail(CodeInvalid, errors.New("no certificate in the CA"))
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hc := r.client(cfg.CAPEM, pin)
	defer hc.CloseIdleConnections()
	base, _ := url.Parse(strings.TrimSpace(cfg.URL))
	base.Path = ""
	c := &client{hc: hc, base: base.String()}
	var out []Machine
	var err error
	switch cfg.Kind {
	case Proxmox:
		out, err = listProxmox(ctx, c, cfg)
	case VMware:
		out, err = listVMware(ctx, c, cfg)
	}
	var he *Error
	if errors.As(err, &he) && he.Code == CodeTLS && pin == "" {
		// What the hypervisor presents, read without the credential.
		he.Certificate = r.Presented(ctx, cfg.URL)
	}
	return out, err
}

func (r *Reader) dial() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if r.Dial != nil {
		return r.Dial
	}
	return targetguard.DialContext
}

// client returns the HTTP client of one reading.
func (r *Reader) client(caPEM, pin string) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		// The administrator accepted this very certificate: it alone is
		// trusted, whatever its chain and names.
		// VerifyConnection runs on resumed sessions too.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- replaced by VerifyConnection: the leaf must match the pinned SHA-256
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != pin {
				return errPinMismatch
			}
			return nil
		}
	} else {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if strings.TrimSpace(caPEM) != "" {
			roots.AppendCertsFromPEM([]byte(caPEM))
		}
		tlsCfg.RootCAs = roots
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		DialContext:           r.dial(),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
		// A proxy of the environment would see the credential.
		Proxy: nil,
	}
	return &http.Client{Transport: tr, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var errPinMismatch = errors.New("the certificate is not the one accepted")

// Presented reads the certificate the hypervisor at u presents, without
// trusting it and without sending anything: nil when it cannot be read.
func (r *Reader) Presented(ctx context.Context, u string) *Certificate {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Scheme != "https" {
		return nil
	}
	host := p.Host
	if p.Port() == "" {
		host = net.JoinHostPort(p.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := r.dial()(ctx, "tcp", host)
	if err != nil {
		return nil
	}
	defer func() { _ = raw.Close() }()
	// #nosec G402 -- only reads the certificate to show it; no credential or request is sent on this connection
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: p.Hostname(), MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	return describe(certs[0])
}

func describe(c *x509.Certificate) *Certificate {
	sum := sha256.Sum256(c.Raw)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	out := &Certificate{Fingerprint: strings.Join(pairs, ":"), Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotAfter: c.NotAfter.UTC()}
	out.Names = append(out.Names, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	return out
}

// client calls one hypervisor.
type client struct {
	hc   *http.Client
	base string
}

const maxResponse = 32 << 20

// statusError is an answer outside 2xx.
type statusError struct{ status int }

func (e *statusError) Error() string { return fmt.Sprintf("status %d", e.status) }

// do sends a request to path (below the base URL) and returns the answer's
// body, bounded. Statuses outside 2xx are errors, except those of keep,
// returned with their body.
func (c *client) do(ctx context.Context, method, path string, header http.Header, body io.Reader, keep ...int) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, nil, fail(CodeBadResponse, err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, classify(err)
	}
	defer func() { _ = res.Body.Close() }()
	kept := false
	for _, k := range keep {
		kept = kept || res.StatusCode == k
	}
	switch {
	case kept:
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return res.StatusCode, nil, fail(CodeUnauthorized, &statusError{res.StatusCode})
	case res.StatusCode < 200 || res.StatusCode > 299:
		return res.StatusCode, nil, fail(CodeBadResponse, &statusError{res.StatusCode})
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return res.StatusCode, nil, classify(err)
	}
	if len(b) > maxResponse {
		return res.StatusCode, nil, fail(CodeTooMany, errors.New("response too large"))
	}
	return res.StatusCode, b, nil
}

func classify(err error) error {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var rec tls.RecordHeaderError
	switch {
	case errors.Is(err, targetguard.ErrDenied):
		return fail(CodeForbidden, err)
	case errors.Is(err, errPinMismatch), errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &hostname),
		errors.As(err, &invalid), errors.As(err, &rec):
		return fail(CodeTLS, err)
	}
	return fail(CodeUnreachable, err)
}

// each runs fn for 0 to n-1 with at most workers at a time.
func each(n, workers int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := range n {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}()
	}
	wg.Wait()
}

// hostAddress returns the address of a CIDR ("10.0.0.5/24") or an IP,
// empty for anything else.
func hostAddress(s string) string {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return ""
}

// usable tells whether an address found on a guest can be a target
// (ADR-0119).
func usable(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Zone() == "" && targetguard.CheckHost(a.String()) == nil
}

// platformOf guesses a core platform from what a hypervisor says of the
// guest system; linux when nothing tells.
func platformOf(hints ...string) string {
	for _, h := range hints {
		h = strings.ToLower(h)
		switch {
		case strings.Contains(h, "darwin"), strings.Contains(h, "macos"), strings.Contains(h, "mac os"):
			return "macos"
		case strings.HasPrefix(h, "win"), strings.Contains(h, "windows"):
			return "windows"
		}
		for _, n := range []string{"junos", "cisco", "nx-os", "nxos", "arista", "mikrotik", "routeros", "fortios", "fortigate", //nolint:misspell // RouterOS is MikroTik's system
			"pan-os", "panos", "vyos", "edgeos", "opnsense", "pfsense"} {
			if strings.Contains(h, n) {
				return "network"
			}
		}
		for _, n := range []string{"freebsd", "openbsd", "netbsd", "solaris", "illumos", "aix", "hp-ux", "unix"} {
			if strings.Contains(h, n) {
				return "unix"
			}
		}
	}
	return "linux"
}

// cleanName makes a hypervisor's name fit an asset's: printable, trimmed,
// at most 200 characters.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}
