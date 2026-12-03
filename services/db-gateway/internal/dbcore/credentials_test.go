// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

type kvOnly struct{}

func (kvOnly) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	return map[string]string{"password": "pw"}, nil
}

type withCert struct {
	kvOnly
	cn, org string
}

const (
	testOrg   = "01a20055-0000-7000-8000-00000000a0a0"
	testAsset = "01a20055-0000-7000-8000-0000000a55e7"
)

func (w withCert) UnwrapCertificate(context.Context, openbao.WrappedCertificate) (openbao.ClientCertificate, error) {
	org := w.org
	if org == "" {
		org = testOrg
	}
	return openbao.ClientCertificate{TLS: tls.Certificate{Leaf: &x509.Certificate{Subject: pkix.Name{CommonName: w.cn, SerialNumber: org}}}}, nil
}

// TestCredentials covers what the gateway signs in with (ADR-0090).
func TestCredentials(t *testing.T) {
	ctx := t.Context()
	verified := Upstream{Mode: UpstreamVerifyFull}
	pw := Grant{Username: "app", CredentialType: "password", Credential: openbao.WrappedSecret{Token: "s.x"}}
	if c, err := (Upstream{}).Credentials(ctx, kvOnly{}, pw); err != nil || c.Password != "pw" || c.Certificate != nil {
		t.Fatalf("password account: %+v %v", c, err)
	}
	cert := Grant{OrgID: testOrg, AssetID: testAsset, Username: "app", CredentialType: CredentialCertificate,
		ClientCertificate: &openbao.WrappedCertificate{Token: "s.c", Mount: "m", Issuer: openbao.AssetIssuer(testAsset), Role: "r", CommonName: "app"}}
	if _, err := (Upstream{Mode: UpstreamRequire}).Credentials(ctx, withCert{cn: "app"}, cert); !errors.Is(err, ErrCertificateNeedsVerifiedServer) {
		t.Fatalf("unverified server: %v", err)
	}
	if _, err := verified.Credentials(ctx, kvOnly{}, cert); err == nil {
		t.Fatal("unwrapped without a certificate unwrapper")
	}
	if _, err := verified.Credentials(ctx, withCert{cn: "postgres"}, cert); err == nil {
		t.Fatal("another user's certificate")
	}
	// PT-07: a certificate of another organization than the grant's.
	if _, err := verified.Credentials(ctx, withCert{cn: "app", org: "01a20055-0000-7000-8000-00000000b0b0"}, cert); err == nil {
		t.Fatal("another organization's certificate")
	}
	// ADR-0091: issued by another database's authority.
	elsewhere := cert
	w := *cert.ClientCertificate
	w.Issuer = openbao.AssetIssuer("01a20055-0000-7000-8000-0000000b55e7")
	elsewhere.ClientCertificate = &w
	if _, err := verified.Credentials(ctx, withCert{cn: "app"}, elsewhere); err == nil {
		t.Fatal("another database's certificate")
	}
	noAsset := cert
	noAsset.AssetID = ""
	if _, err := verified.Credentials(ctx, withCert{cn: "app"}, noAsset); err == nil {
		t.Fatal("a grant without its asset")
	}
	none := cert
	none.ClientCertificate = nil
	if _, err := verified.Credentials(ctx, withCert{cn: "app"}, none); err == nil {
		t.Fatal("a grant without its certificate")
	}
	c, err := verified.Credentials(ctx, withCert{cn: "app"}, cert)
	if err != nil || c.Certificate == nil || c.Password != "" {
		t.Fatalf("certificate alone: %+v %v", c, err)
	}
	if cfg, _ := verified.TLSConfigWith("db", c); cfg.GetClientCertificate == nil {
		t.Fatal("no client certificate presented")
	}
	if cfg, _ := verified.TLSConfigWith("db", Credentials{Password: "pw"}); cfg.GetClientCertificate != nil {
		t.Fatal("a client certificate presented for a password account")
	}
	both := cert
	both.Credential = openbao.WrappedSecret{Token: "s.x"}
	if c, err := verified.Credentials(ctx, withCert{cn: "app"}, both); err != nil || c.Certificate == nil || c.Password != "pw" {
		t.Fatalf("certificate and password: %+v %v", c, err)
	}
}
