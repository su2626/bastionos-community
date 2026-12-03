// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// testOrg is the organization of the tests' certificates.
const testOrg = "01a20055-d0e1-701a-9c17-6159933c163a"

var testIssuerName = AssetIssuer("01a20055-d0e1-701a-9c17-0000000a55e7")

// testIssuer signs client certificates as the PKI role would.
type testIssuer struct {
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "BastionOS database clients"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssuer{ca: ca, key: key}
}

// issue returns the certificate and key PEM for cn; change edits the
// template first.
func (i *testIssuer) issue(t *testing.T, cn, sn string, change func(*x509.Certificate)) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(0x2a), Subject: pkix.Name{CommonName: cn, SerialNumber: sn, Organization: []string{"BastionOS"}},
		NotBefore: time.Now().Add(-30 * time.Second), NotAfter: time.Now().Add(CertificateTTL),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if change != nil {
		change(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, i.ca, &key.PublicKey, i.key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
}

func TestWrapAndUnwrapCertificate(t *testing.T) {
	f, c := wrapClient(t)
	iss := newTestIssuer(t)
	var change func(*x509.Certificate)
	f.issue = func(cn, sn string) map[string]any {
		cert, key := iss.issue(t, cn, sn, change)
		return map[string]any{"certificate": cert, "private_key": key, "serial_number": "2a"}
	}
	ctx := t.Context()

	w, err := c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	if f.wrapTTLs[0] != "60s" || w.Mount != DefaultPKIMount || w.Issuer != testIssuerName || w.Role != DefaultPKIRole || w.CommonName != "app_user" {
		t.Fatalf("wrapped: %v (wrap TTL %q)", w, f.wrapTTLs[0])
	}
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "credential", w)
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", w, w, w, w), logged.String()} {
		if strings.Contains(s, w.Token) {
			t.Fatalf("token leaked: %s", s)
		}
	}
	got, err := c.UnwrapCertificate(ctx, w)
	if err != nil || got.TLS.Leaf.Subject.CommonName != "app_user" || got.Serial != "2a" {
		t.Fatalf("unwrap: %+v %v", got.Serial, err)
	}
	// Single use.
	if _, err := c.UnwrapCertificate(ctx, w); !errors.Is(err, ErrWrapInvalid) {
		t.Fatalf("second unwrap: %v", err)
	}

	// A token of another user's certificate, or of a KV read, is refused.
	w, err = c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	other := w
	other.CommonName = "postgres"
	if _, err := c.UnwrapCertificate(ctx, other); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("another user: %v", err)
	}
	// ADR-0091: a token of another database's issue.
	w, err = c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	other = w
	other.Issuer = AssetIssuer("01a20055-d0ea-71f0-954c-00e930ee89da")
	if _, err := c.UnwrapCertificate(ctx, other); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("another database: %v", err)
	}
	for _, iss := range []string{"", "default", "asset-x", "asset-../../sys"} {
		if _, err := c.WrapCertificate(ctx, iss, "app_user", testOrg, MaxWrapTTL); err == nil {
			t.Fatalf("issuer %q accepted", iss)
		}
	}
	// PT-07: the certificate is for the organization the grant names.
	w, err = c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL)
	if err != nil || w.Organization != testOrg {
		t.Fatal(w, err)
	}
	other = w
	other.Organization = "01a20055-d0ea-71f0-954c-00e930ee89da"
	if _, err := c.UnwrapCertificate(ctx, other); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("another organization: %v", err)
	}
	for _, org := range []string{"", "acme", "01A20055-D0E1-701A-9C17-6159933C163A"} {
		if _, err := c.WrapCertificate(ctx, testIssuerName, "app_user", org, MaxWrapTTL); err == nil {
			t.Fatalf("organization %q accepted", org)
		}
	}
	kv, err := c.WrapKV(ctx, accountPath, 1, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.UnwrapCertificate(ctx, WrappedCertificate{Token: kv.Token, Mount: DefaultPKIMount, Issuer: testIssuerName, Role: DefaultPKIRole, CommonName: "app_user", Organization: testOrg}); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("a KV read: %v", err)
	}

	// What the role should never issue is refused once unwrapped.
	for name, ch := range map[string]func(*x509.Certificate){
		"server certificate": func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		},
		"long life": func(c *x509.Certificate) { c.NotAfter = time.Now().Add(time.Hour) },
		"expired":   func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) },
		"authority": func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true },
		// PT-07: a certificate of another organization.
		"another organization": func(c *x509.Certificate) { c.Subject.SerialNumber = "01a20055-d0ea-71f0-954c-00e930ee89da" },
		"no organization":      func(c *x509.Certificate) { c.Subject.SerialNumber = "" },
	} {
		change = ch
		w, err := c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.UnwrapCertificate(ctx, w); !errors.Is(err, ErrWrapMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	change = nil

	// A server that ignores the wrapping request: the key is dropped.
	f.unwrap = true
	if _, err := c.WrapCertificate(ctx, testIssuerName, "app_user", testOrg, MaxWrapTTL); err == nil || !strings.Contains(err.Error(), "not wrapped") {
		t.Fatalf("unwrapped answer: %v", err)
	}
}

func TestPKIRequirementsAreOptional(t *testing.T) {
	cfg := &Config{KVMount: "bastionos-kv", TransitMount: "bastionos-transit", PKIMount: DefaultPKIMount, PKIRole: DefaultPKIRole}
	reqs, err := Requirements("controlplane", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, r := range reqs {
		if strings.HasPrefix(r.Path, DefaultPKIMount+"/") {
			found++
			if !r.Optional {
				t.Fatalf("%s is not optional", r.Path)
			}
		}
	}
	if found != 5 {
		t.Fatalf("%d PKI requirements", found)
	}
	for _, g := range []string{"ssh-gateway", "db-gateway"} {
		reqs, _ := Requirements(g, cfg)
		for _, r := range reqs {
			if strings.HasPrefix(r.Path, DefaultPKIMount+"/") {
				t.Fatalf("%s needs %s", g, r.Path)
			}
		}
	}
}

// An intermediate mount: the issue's ca_chain names the intermediate and
// the root. The certificate presented carries the intermediate, not the
// root, so that a server trusting the root builds the chain.
func TestUnwrapCertificateKeepsIntermediates(t *testing.T) {
	root := newTestIssuer(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Customer intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root.ca, &key.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	iss := &testIssuer{ca: inter, key: key}
	pemOf := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	f, c := wrapClient(t)
	f.issue = func(cn, sn string) map[string]any {
		cert, k := iss.issue(t, cn, sn, nil)
		return map[string]any{"certificate": cert, "private_key": k, "serial_number": "2a",
			"issuing_ca": pemOf(inter), "ca_chain": []string{pemOf(inter), pemOf(root.ca)}}
	}
	w, err := c.WrapCertificate(t.Context(), testIssuerName, "app_user", testOrg, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.UnwrapCertificate(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TLS.Certificate) != 2 || !bytes.Equal(got.TLS.Certificate[1], inter.Raw) {
		t.Fatalf("chain: %d certificates", len(got.TLS.Certificate))
	}
	roots, mids := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.ca)
	mids.AddCert(inter)
	if _, err := got.TLS.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: mids,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
}

// pki answers the issuer operations of the PKI mount, like OpenBao: a
// missing issuer is a 500 that says so.
func (f *wrapBao) pki(w http.ResponseWriter, r *http.Request, raw []byte, write func(int, any)) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/bastionos-pki/")
	missing := func(ref string) {
		write(http.StatusInternalServerError, map[string]any{"errors": []string{"unable to find PKI issuer for reference: " + ref}})
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(path, "issuer/") && strings.HasSuffix(path, "/json"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "issuer/"), "/json")
		p, ok := f.issuers[name]
		if !ok {
			missing(name)
			return
		}
		write(http.StatusOK, map[string]any{"data": map[string]any{"issuer_name": name, "certificate": p}})
	case r.Method != http.MethodGet && path == "issuers/generate/root/internal":
		var req struct {
			IssuerName string `json:"issuer_name"`
			KeyName    string `json:"key_name"`
			KeyType    string `json:"key_type"`
		}
		_ = json.Unmarshal(raw, &req)
		if _, ok := f.issuers[req.IssuerName]; ok {
			write(http.StatusBadRequest, map[string]any{"errors": []string{"issuer name already in use"}})
			return
		}
		if req.KeyName != req.IssuerName || req.KeyType != "ec" {
			write(http.StatusBadRequest, map[string]any{"errors": []string{"unexpected request"}})
			return
		}
		p := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw}))
		f.issuers[req.IssuerName], f.keys[req.KeyName] = p, true
		write(http.StatusOK, map[string]any{"data": map[string]any{"certificate": p, "issuer_name": req.IssuerName}})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "issuer/"):
		delete(f.issuers, strings.TrimPrefix(path, "issuer/"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "key/"):
		name := strings.TrimPrefix(path, "key/")
		if _, ok := f.issuers[name]; ok {
			write(http.StatusBadRequest, map[string]any{"errors": []string{"key in use"}})
			return
		}
		delete(f.keys, name)
		w.WriteHeader(http.StatusNoContent)
	default:
		write(http.StatusNotFound, map[string]any{"errors": []string{}})
	}
}

// TestDatabaseIssuers covers the authority of each database (ADR-0091).
func TestDatabaseIssuers(t *testing.T) {
	f, c := wrapClient(t)
	f.issuers, f.keys, f.root = map[string]string{}, map[string]bool{}, newTestIssuer(t).ca
	ctx := t.Context()
	if _, err := c.Issuer(ctx, testIssuerName); !errors.Is(err, ErrNoIssuer) {
		t.Fatalf("missing: %v", err)
	}
	a, created, err := c.EnsureIssuer(ctx, testIssuerName, "pg-prod")
	if err != nil || !created || a.SHA256 == "" || !strings.HasPrefix(a.Certificate, "-----BEGIN CERTIFICATE-----") || a.NotAfter.IsZero() {
		t.Fatalf("create: %+v %v %v", a, created, err)
	}
	b, created, err := c.EnsureIssuer(ctx, testIssuerName, "pg-prod")
	if err != nil || created || b.SHA256 != a.SHA256 {
		t.Fatalf("again: %v %v", created, err)
	}
	if got, err := c.Issuer(ctx, testIssuerName); err != nil || got.SHA256 != a.SHA256 {
		t.Fatalf("read: %v", err)
	}
	for _, name := range []string{"", "default", "asset-x", "asset-../../sys"} {
		if _, err := c.Issuer(ctx, name); err == nil {
			t.Fatalf("issuer %q read", name)
		}
		if _, _, err := c.EnsureIssuer(ctx, name, "x"); err == nil {
			t.Fatalf("issuer %q created", name)
		}
		if err := c.DeleteIssuer(ctx, name); err == nil {
			t.Fatalf("issuer %q deleted", name)
		}
	}
	if err := c.DeleteIssuer(ctx, testIssuerName); err != nil || len(f.issuers) != 0 || len(f.keys) != 0 {
		t.Fatalf("delete: %v %v %v", err, f.issuers, f.keys)
	}
	if err := c.DeleteIssuer(ctx, testIssuerName); err != nil {
		t.Fatalf("delete twice: %v", err)
	}
}
