// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

type leafOpts struct {
	spiffe   []string
	usages   []x509.ExtKeyUsage
	notAfter time.Time
}

// issue writes cert.pem, key.pem and ca.pem into a new directory.
func (c *ca) issue(t *testing.T, o leafOpts) *Config {
	t.Helper()
	dir := t.TempDir()
	c.write(t, dir, o)
	return &Config{CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"),
		CAFile: filepath.Join(dir, "ca.pem"), TrustDomain: "bastionos"}
}

func (c *ca) write(t *testing.T, dir string, o leafOpts) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if o.usages == nil {
		o.usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(time.Hour)
	}
	var uris []*url.URL
	for _, s := range o.spiffe {
		u, _ := url.Parse(s)
		uris = append(uris, u)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: o.notAfter,
		URIs: uris, ExtKeyUsage: o.usages, KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	must(t, os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "ca.pem"), c.pem, 0o600))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func source(t *testing.T, cfg *Config) *Source {
	t.Helper()
	s, err := NewSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// serve starts an mTLS server allowing the given identities and returns
// its URL. The handler echoes the peer ID.
func serve(t *testing.T, s *Source, allowed ...string) string {
	t.Helper()
	// Not httptest.StartTLS: it installs its own certificate.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, PeerID(r.TLS))
		})}
	go func() { _ = srv.Serve(tls.NewListener(ln, s.ServerConfig(allowed...))) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String()
}

func get(s *Source, server, url string) (string, error) {
	tr := &http.Transport{TLSClientConfig: s.ClientConfig(server)}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

const (
	cpID  = "spiffe://bastionos/controlplane"
	sshID = "spiffe://bastionos/gateway/ssh"
)

func TestGatewayToControlPlane(t *testing.T) {
	a := newCA(t)
	cp := source(t, a.issue(t, leafOpts{spiffe: []string{cpID}}))
	gw := source(t, a.issue(t, leafOpts{spiffe: []string{sshID + "/ssh-gw-0"}}))
	url := serve(t, cp, SSHGateway, DBGateway)
	got, err := get(gw, ControlPlane, url)
	if err != nil || got != sshID+"/ssh-gw-0" {
		t.Fatalf("got %q, %v", got, err)
	}
	if gw.Self() != sshID+"/ssh-gw-0" || cp.Self() != cpID {
		t.Fatal("self identity")
	}
}

func TestRejections(t *testing.T) {
	a, other := newCA(t), newCA(t)
	cp := source(t, a.issue(t, leafOpts{spiffe: []string{cpID}}))
	url := serve(t, cp, SSHGateway)

	cases := map[string]struct {
		client *Config
		server string
	}{
		"client from another CA":     {other.issue(t, leafOpts{spiffe: []string{sshID}}), ControlPlane},
		"identity not allowed":       {a.issue(t, leafOpts{spiffe: []string{"spiffe://bastionos/gateway/db"}}), ControlPlane},
		"prefix is not a child path": {a.issue(t, leafOpts{spiffe: []string{"spiffe://bastionos/gateway/sshx"}}), ControlPlane},
		"other trust domain":         {a.issue(t, leafOpts{spiffe: []string{"spiffe://evil/gateway/ssh"}}), ControlPlane},
		"server-only certificate":    {a.issue(t, leafOpts{spiffe: []string{sshID}, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}), ControlPlane},
		"server is not who we want":  {a.issue(t, leafOpts{spiffe: []string{sshID}}), DBGateway},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// Certificates of another trust domain cannot even build a source:
			// load them with that trust domain to exercise the server side.
			if strings.Contains(name, "trust domain") {
				c.client.TrustDomain = "evil"
			}
			s, err := NewSource(c.client)
			if err != nil {
				t.Fatalf("source: %v", err)
			}
			if got, err := get(s, c.server, url); err == nil {
				t.Fatalf("accepted, peer %q", got)
			}
		})
	}

	// No client certificate at all.
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}} // #nosec G402 -- test
	if resp, err := (&http.Client{Transport: tr}).Get(url); err == nil {
		_ = resp.Body.Close()
		t.Fatal("anonymous client accepted")
	}
}

func TestSourceRejectsUnusableMaterial(t *testing.T) {
	a, other := newCA(t), newCA(t)
	for name, cfg := range map[string]*Config{
		"no spiffe id":   a.issue(t, leafOpts{}),
		"two spiffe ids": a.issue(t, leafOpts{spiffe: []string{cpID, sshID}}),
		"wrong domain":   a.issue(t, leafOpts{spiffe: []string{"spiffe://other/controlplane"}}),
		"expired":        a.issue(t, leafOpts{spiffe: []string{cpID}, notAfter: time.Now().Add(-time.Minute)}),
	} {
		if _, err := NewSource(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg := a.issue(t, leafOpts{spiffe: []string{cpID}})
	must(t, os.WriteFile(cfg.CAFile, other.pem, 0o600))
	if _, err := NewSource(cfg); err == nil {
		t.Error("certificate not signed by the configured CA accepted")
	}
}

func TestRotation(t *testing.T) {
	old := reloadEvery
	reloadEvery = 0
	t.Cleanup(func() { reloadEvery = old })
	a := newCA(t)
	cpCfg := a.issue(t, leafOpts{spiffe: []string{cpID}})
	cp := source(t, cpCfg)
	url := serve(t, cp, SSHGateway)
	gwCfg := a.issue(t, leafOpts{spiffe: []string{sshID + "/a"}})
	gw := source(t, gwCfg)
	if got, _ := get(gw, ControlPlane, url); got != sshID+"/a" {
		t.Fatalf("before rotation: %q", got)
	}
	first := cp.NotAfter()
	time.Sleep(10 * time.Millisecond)
	a.write(t, filepath.Dir(gwCfg.CertFile), leafOpts{spiffe: []string{sshID + "/b"}})
	a.write(t, filepath.Dir(cpCfg.CertFile), leafOpts{spiffe: []string{cpID}, notAfter: time.Now().Add(2 * time.Hour)})
	if got, _ := get(gw, ControlPlane, url); got != sshID+"/b" {
		t.Fatalf("rotated client certificate not used: %q", got)
	}
	if !cp.NotAfter().After(first) {
		t.Fatal("rotated server certificate not loaded")
	}
}

func TestLoad(t *testing.T) {
	load := func(env map[string]string) (*Config, error) {
		l := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		c := Load(l)
		return c, l.Err()
	}
	if c, err := load(nil); c != nil || err != nil {
		t.Fatal("unset must disable internal TLS")
	}
	if _, err := load(map[string]string{"BASTION_INTERNAL_TLS_CERT_FILE": "/c"}); err == nil {
		t.Fatal("partial configuration accepted")
	}
	c, err := load(map[string]string{"BASTION_INTERNAL_TLS_CERT_FILE": "/c", "BASTION_INTERNAL_TLS_KEY_FILE": "/k", "BASTION_INTERNAL_TLS_CA_FILE": "/ca"})
	if err != nil || c.ID(SSHGateway) != sshID {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := load(map[string]string{"BASTION_INTERNAL_TLS_CERT_FILE": "/c", "BASTION_INTERNAL_TLS_KEY_FILE": "/k", "BASTION_INTERNAL_TLS_CA_FILE": "/ca", "BASTION_INTERNAL_TLS_TRUST_DOMAIN": "Bad Domain"}); err == nil {
		t.Fatal("invalid trust domain accepted")
	}
}

// Replicas of a gateway reach each other: a peer of the same kind (or one
// of its instances) is accepted both ways; another component is not.
func TestPeers(t *testing.T) {
	a := newCA(t)
	gw0 := source(t, a.issue(t, leafOpts{spiffe: []string{sshID + "/ssh-gw-0"}}))
	gw1 := source(t, a.issue(t, leafOpts{spiffe: []string{sshID}}))
	db := source(t, a.issue(t, leafOpts{spiffe: []string{"spiffe://bastionos/gateway/db"}}))
	peerGet := func(s *Source, url string) (string, error) {
		c := PeerHTTPClient(s, SSHGateway)
		c.Timeout = 5 * time.Second
		resp, err := c.Get(url)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	url := serve(t, gw1, SSHGateway)
	if got, err := peerGet(gw0, url); err != nil || got != sshID+"/ssh-gw-0" {
		t.Fatalf("peer: %q %v", got, err)
	}
	if _, err := peerGet(db, url); err == nil {
		t.Fatal("a database gateway reached an SSH gateway's peer listener")
	}
	// A server of another kind is refused by the peer client.
	if _, err := peerGet(gw0, serve(t, db, SSHGateway)); err == nil {
		t.Fatal("the peer client accepted a database gateway")
	}
}
