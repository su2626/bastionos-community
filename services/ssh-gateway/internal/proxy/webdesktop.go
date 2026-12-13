// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/webproxy"
)

// Web sessions (ADR-0125). A ticket of mode web opens the asset's web
// interface in an isolated browser at the browser service, drawn as a
// desktop: guacd speaks VNC to the browser's display, the gateway relays
// and records it as for any desktop. The gateway
//
//   - reads the asset's TLS certificate on a connection of its own: a
//     certificate the system's authorities vouch for is used as is,
//     another one is trusted on first use by the control plane and then
//     required (its public key, pinned in the browser);
//   - opens the session's proxy, the browser's only way out: it accepts
//     the browser service's address only and reaches the asset's origin
//     only, by the asset's route and the target address guard;
//   - has the browser service start a browser on the asset's page, with
//     the account's credential to sign in with, which the user never sees;
//   - hands guacd the browser's VNC stream as a one-shot loopback forward.

// WebTarget is what a grant of mode web opens.
type WebTarget struct {
	Scheme string `json:"scheme"` // https or http
	// Path is the page opened first, from "/".
	Path string `json:"path"`
	// Certificate is the SHA-256 of the public key (SPKI) of the asset's
	// certificate trusted on first use, lowercase hex pairs separated by
	// colons; "" before the first connection or with a certificate the
	// system's authorities vouch for.
	Certificate string   `json:"certificate,omitempty"`
	Login       WebLogin `json:"login"`
}

// WebLogin is how the browser signs in.
type WebLogin struct {
	Mode             string `json:"mode"` // form, basic or none
	UsernameSelector string `json:"username_selector,omitempty"`
	PasswordSelector string `json:"password_selector,omitempty"`
	SubmitSelector   string `json:"submit_selector,omitempty"`
}

var (
	// errWebCertificate: the asset presented another certificate than the
	// one trusted.
	errWebCertificate = errors.New("web certificate not trusted")
	errNoBrowser      = errors.New("no browser service")
)

const (
	msgNoBrowser       = "Web sessions are not available on this BastionOS gateway. Ask an administrator."
	msgBrowserBusy     = "Too many web sessions are open: try again in a moment."
	msgWebCertificate  = "The web interface's certificate changed: the connection was refused. Ask an administrator to check the asset."
	webProbeTimeout    = 10 * time.Second
	webDefaultScheme   = "https"
	webMaxPathLength   = 1024
	reasonNoBrowser    = "web_sessions_unavailable"
	reasonBrowserBusy  = "web_sessions_busy"
	reasonWebCertError = "web_certificate_mismatch"
)

// webURL is the first page of the session.
func webURL(g Grant) (string, error) {
	w := g.Web
	if w == nil || (w.Scheme != "https" && w.Scheme != "http") {
		return "", errors.New("web grant without a scheme")
	}
	path := w.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || len(path) > webMaxPathLength || strings.ContainsAny(path, " \t\r\n\\#") {
		return "", errors.New("web grant with an invalid path")
	}
	host := g.Address
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (w.Scheme == "https" && g.Port != 443) || (w.Scheme == "http" && g.Port != 80) {
		host += ":" + strconv.Itoa(g.Port)
	}
	return w.Scheme + "://" + host + path, nil
}

// spkiFingerprint is the SHA-256 of a certificate's public key, as hex
// pairs and as base64 (Chromium's form).
func spkiFingerprint(c *x509.Certificate) (hexPairs, b64 string) {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":"), base64.StdEncoding.EncodeToString(sum[:])
}

// checkWebCertificate reads the asset's certificate. It returns the
// public keys the browser accepts whatever their chain: none when the
// system's authorities vouch for the certificate, the pinned one
// otherwise, once the control plane trusts it.
func (s *Server) checkWebCertificate(ctx context.Context, g Grant, dial func(context.Context) (net.Conn, error)) ([]string, error) {
	nc, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = nc.Close() }()
	host := g.Address
	cfg := &tls.Config{
		// The chain is checked below, against the system's authorities
		// first, then the pinned key: no connection trusts it unchecked.
		InsecureSkipVerify: true, // #nosec G402 -- verified below (ADR-0125)
		MinVersion:         tls.VersionTLS12,
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	tc := tls.Client(nc, cfg)
	_ = tc.SetDeadline(time.Now().Add(webProbeTimeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake with the asset: %w", err)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("the asset presented no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err == nil {
		return nil, nil // a public chain: the browser checks it itself
	}
	fp, b64 := spkiFingerprint(certs[0])
	if err := s.CP.WebCertificate(ctx, g, fp); err != nil {
		if Code(err) == "CERTIFICATE_MISMATCH" {
			return nil, fmt.Errorf("%w: %s", errWebCertificate, fp)
		}
		return nil, err
	}
	return []string{b64}, nil
}

// webDial returns how the session reaches the asset: by its route, a
// jump host's connection opened once and shared by the browser's
// connections.
func (s *Server) webDial(g Grant, jauth []ssh.AuthMethod) (dial func(context.Context) (net.Conn, error), closeAll func()) {
	var mu sync.Mutex
	var jump *ssh.Client
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dial = func(ctx context.Context) (net.Conn, error) {
		if g.Jump == nil {
			nc, _, err := s.dialTargetWith(ctx, g, jauth, nil)
			return nc, err
		}
		mu.Lock()
		if jump == nil {
			defer mu.Unlock()
			nc, jc, err := s.dialTargetWith(ctx, g, jauth, nil)
			if err != nil {
				return nil, err
			}
			jump = jc
			return nc, nil
		}
		jc := jump
		mu.Unlock()
		dctx, cancel := context.WithTimeout(ctx, s.dialTimeout())
		defer cancel()
		return jc.DialContext(dctx, "tcp", addr)
	}
	closeAll = func() {
		mu.Lock()
		defer mu.Unlock()
		if jump != nil {
			_ = jump.Close()
			jump = nil
		}
	}
	return dial, closeAll
}

// webBrowser is the browser and proxy of a web session.
type webBrowser struct {
	vnc   net.Conn
	stop  func()
	proxy *webproxy.Proxy
}

// openBrowser starts the browser of a web session and returns its VNC
// stream.
func (s *Server) openBrowser(ctx context.Context, g Grant, jauth []ssh.AuthMethod, password string, width, height int, log *slog.Logger) (*webBrowser, error) {
	if s.Browser == nil {
		return nil, errNoBrowser
	}
	start, err := webURL(g)
	if err != nil {
		return nil, err
	}
	dial, closeDial := s.webDial(g, jauth)
	var spki []string
	if g.Web.Scheme == "https" {
		if spki, err = s.checkWebCertificate(ctx, g, dial); err != nil {
			closeDial()
			return nil, err
		}
	}
	route, err := s.Browser.Route(ctx)
	if err != nil {
		closeDial()
		return nil, fmt.Errorf("%w: %w", errNoBrowser, err)
	}
	p := &webproxy.Proxy{
		Origin: webproxy.Origin{Scheme: g.Web.Scheme, Host: g.Address, Port: g.Port},
		Dial:   dial,
		Peers:  []net.IP{route.remote},
		Log:    log,
	}
	paddr, err := p.Listen(route.local.String())
	if err != nil {
		closeDial()
		return nil, fmt.Errorf("session proxy: %w", err)
	}
	cleanup := func() {
		p.Close()
		closeDial()
	}
	login := browserLogin{Mode: g.Web.Login.Mode, UsernameSelector: g.Web.Login.UsernameSelector,
		PasswordSelector: g.Web.Login.PasswordSelector, SubmitSelector: g.Web.Login.SubmitSelector}
	if login.Mode == "" {
		login.Mode = "form"
	}
	if login.Mode != "none" {
		login.Username, login.Password = g.Username, password
	}
	id, err := s.Browser.Start(ctx, route, browserSpec{URL: start, Proxy: paddr, SPKI: spki, Width: width, Height: height, Login: login})
	if err != nil {
		cleanup()
		return nil, err
	}
	vc, err := s.Browser.VNC(ctx, route, id)
	if err != nil {
		s.Browser.Stop(route, id)
		cleanup()
		return nil, fmt.Errorf("%w: %w", errNoBrowser, err)
	}
	var once sync.Once
	return &webBrowser{vnc: vc, proxy: p, stop: func() {
		once.Do(func() {
			_ = vc.Close()
			s.Browser.Stop(route, id)
			cleanup()
		})
	}}, nil
}

// webFailure is the reason, code and message of a web session refused.
func webFailure(err error) (reason, code, msg string) {
	switch {
	case errors.Is(err, errNoBrowser):
		return reasonNoBrowser, "UNAVAILABLE", msgNoBrowser
	case errors.Is(err, errBrowserBusy):
		return reasonBrowserBusy, "UNAVAILABLE", msgBrowserBusy
	case errors.Is(err, errWebCertificate):
		return reasonWebCertError, "CERTIFICATE_MISMATCH", msgWebCertificate
	}
	return connectFailure(err)
}
