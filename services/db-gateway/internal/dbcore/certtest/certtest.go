// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package certtest stands for OpenBao's PKI role in the database gateway's
// tests (ADR-0090): it issues client certificates with the test authority
// of scripts/db-cert-targets.sh, which the test servers trust.
package certtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// Org is the organization the test servers trust (the subject's
// serialNumber, PT-07); OtherOrg is one they do not.
const (
	Org      = "01a20055-0000-7000-8000-00000000a0a0"
	OtherOrg = "01a20055-0000-7000-8000-00000000b0b0"
	// Asset is the database asset of the test grants (ADR-0091).
	Asset = "01a20055-0000-7000-8000-0000000a55e7"
)

// Targets are the servers of scripts/db-cert-targets.sh.
type Targets struct {
	PostgreSQL, MySQL string // host:port
	// Roots trusts the servers' certificates.
	Roots *x509.CertPool
	ca    *x509.Certificate
	key   any
}

// Load reads BASTION_TEST_CERT_*; it skips t when they are not set.
func Load(t *testing.T) *Targets {
	t.Helper()
	certFile, keyFile := os.Getenv("BASTION_TEST_CERT_CA_CERT"), os.Getenv("BASTION_TEST_CERT_CA_KEY")
	if certFile == "" || keyFile == "" {
		t.Skip("BASTION_TEST_CERT_CA_CERT not set (scripts/db-cert-targets.sh)")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &Targets{PostgreSQL: os.Getenv("BASTION_TEST_CERT_PG_ADDR"), MySQL: os.Getenv("BASTION_TEST_CERT_MYSQL_ADDR"),
		Roots: roots, ca: ca, key: pair.PrivateKey}
}

// Unwrapper answers UnwrapKV with Password (when not empty) and
// UnwrapCertificate with a certificate for the wrapped common name and
// organization,
// signed by the test authority. Subject is its subject when set, as a
// misbehaving issuer would.
type Unwrapper struct {
	T        *Targets
	Password string
	Subject  *pkix.Name
	Issued   int
}

// UnwrapKV implements dbcore.Unwrapper.
func (u *Unwrapper) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	if u.Password == "" {
		return nil, errors.New("no password")
	}
	return map[string]string{"password": u.Password}, nil
}

// UnwrapCertificate implements dbcore.CertificateUnwrapper.
func (u *Unwrapper) UnwrapCertificate(_ context.Context, w openbao.WrappedCertificate) (openbao.ClientCertificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return openbao.ClientCertificate{}, err
	}
	subject := pkix.Name{Organization: []string{"BastionOS"}, CommonName: w.CommonName, SerialNumber: w.Organization}
	if u.Subject != nil {
		subject = *u.Subject
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject,
		NotBefore: time.Now().Add(-30 * time.Second), NotAfter: time.Now().Add(openbao.CertificateTTL),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, u.T.ca, &key.PublicKey, u.T.key)
	if err != nil {
		return openbao.ClientCertificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return openbao.ClientCertificate{}, err
	}
	u.Issued++
	return openbao.ClientCertificate{TLS: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		Serial: leaf.SerialNumber.Text(16)}, nil
}

// PEM is the authority's certificate.
func (t *Targets) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: t.ca.Raw})
}
