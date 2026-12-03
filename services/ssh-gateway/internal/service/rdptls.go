// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// rdpCertificate is the certificate of the RDP listener when none is
// configured (ADR-0109): a self-signed ECDSA P-256 certificate whose key
// is derived from the gateway's SSH host key, signed deterministically.
// It is the same on every start and on every replica that shares the host
// key, so that a client asked to trust it once is not asked again.
func rdpCertificate(hostKey crypto.PrivateKey) (tls.Certificate, error) {
	der, err := x509.MarshalPKCS8PrivateKey(hostKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	var key *ecdsa.PrivateKey
	for i := byte(0); key == nil; i++ {
		if i == 16 {
			return tls.Certificate{}, errors.New("rdp certificate: no key")
		}
		h := sha256.New()
		h.Write([]byte("BastionOS RDP listener key v1"))
		h.Write([]byte{i})
		h.Write(der)
		key, _ = ecdsa.ParseRawPrivateKey(elliptic.P256(), h.Sum(nil))
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial := sha256.Sum256(pub)
	tpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial[:16]),
		Subject:               pkix.Name{CommonName: "BastionOS RDP"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2046, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	// A nil source of randomness: deterministic ECDSA signatures (RFC
	// 6979), hence the same certificate each time.
	cert, err := x509.CreateCertificate(nil, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}, nil
}
