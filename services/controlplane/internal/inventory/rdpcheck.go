// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"regexp"
	"strings"
)

// How an asset's RDP certificate is checked (ADR-0135).
const (
	RDPCheckFirstUse  = "first_use"
	RDPCheckPinned    = "pinned"
	RDPCheckAuthority = "authority"
)

// maxRDPCA bounds the authorities of one asset, in bytes of PEM.
const maxRDPCA = 64 << 10

var dnsName = regexp.MustCompile(`^(?i)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$`)

// NormalizeRDPFingerprint reads a SHA-256 fingerprint written as hex
// pairs, with or without colons or spaces, with or without SHA256:, and
// returns it as the column keeps it: lowercase pairs separated by colons.
func NormalizeRDPFingerprint(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) > 7 && strings.EqualFold(v[:7], "sha256:") {
		v = v[7:]
	}
	v = strings.NewReplacer(":", "", " ", "", "-", "").Replace(v)
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		return "", false
	}
	h := hex.EncodeToString(b)
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String(), true
}

// ParseRDPCA reads the certificates of authorities in PEM.
func ParseRDPCA(v string) (*x509.CertPool, bool) {
	if len(v) > maxRDPCA {
		return nil, false
	}
	pool := x509.NewCertPool()
	rest := []byte(v)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, false
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, false
	}
	return pool, true
}

// validCertName reports whether v is a host name or an IP address a
// certificate can be issued for.
func validCertName(v string) bool {
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	return len(v) <= 253 && dnsName.MatchString(v)
}

// normalizeRDPCheck checks and normalizes the RDP certificate fields of up.
func normalizeRDPCheck(up *AssetUpdate) bool {
	if c := up.RDPCertificateCheck; c != nil && *c != RDPCheckFirstUse && *c != RDPCheckPinned && *c != RDPCheckAuthority {
		return false
	}
	if p := up.RDPCertificatePin; p != nil {
		if up.ForgetRDPCertificate {
			return false
		}
		v, ok := NormalizeRDPFingerprint(*p)
		if !ok {
			return false
		}
		up.RDPCertificatePin = &v
	}
	if c := up.RDPCertificateCA; c != nil && *c != "" {
		v := strings.TrimSpace(*c) + "\n"
		if _, ok := ParseRDPCA(v); !ok {
			return false
		}
		up.RDPCertificateCA = &v
	}
	if n := up.RDPCertificateName; n != nil && *n != "" {
		v := strings.ToLower(strings.TrimSpace(*n))
		if !validCertName(v) {
			return false
		}
		up.RDPCertificateName = &v
	}
	return true
}
