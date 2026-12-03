// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"
)

// The derived certificate is the same for the same host key, another for
// another key, and valid for TLS servers.
func TestRDPCertificate(t *testing.T) {
	_, k1, _ := ed25519.GenerateKey(rand.Reader)
	_, k2, _ := ed25519.GenerateKey(rand.Reader)
	a, err := rdpCertificate(k1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rdpCertificate(k1)
	c, _ := rdpCertificate(k2)
	if !bytes.Equal(a.Certificate[0], b.Certificate[0]) {
		t.Fatal("not deterministic")
	}
	if bytes.Equal(a.Certificate[0], c.Certificate[0]) {
		t.Fatal("same certificate for two keys")
	}
	cert, err := x509.ParseCertificate(a.Certificate[0])
	if err != nil || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("%v %v", cert, err)
	}
}
