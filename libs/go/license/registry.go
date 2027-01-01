// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"
)

// TrustedKey is an operational signing key published in the trust registry.
type TrustedKey struct {
	Kid       string    `json:"kid"`
	PublicKey string    `json:"public_key"` // base64url, 32 bytes
	NotBefore time.Time `json:"not_before"` // licenses issued before this are rejected
	NotAfter  time.Time `json:"not_after"`  // licenses issued after this are rejected
}

// TrustRegistry lists the operational keys and revocations. It is signed by
// the offline root key and carries a monotonic version for rollback
// protection.
type TrustRegistry struct {
	Version           uint64       `json:"version"`
	IssuedAt          time.Time    `json:"issued_at"`
	Keys              []TrustedKey `json:"keys"`
	RevokedKids       []string     `json:"revoked_kids"`
	RevokedLicenseIDs []string     `json:"revoked_license_ids"`
}

// ErrRollback is returned when a registry older than the last accepted one
// is presented.
var ErrRollback = errors.New("trust registry version rollback")

// VerifyRegistry checks the root signature and rollback protection.
// minVersion is the highest registry version previously accepted by this
// installation (0 when none); callers must persist the returned version.
func VerifyRegistry(doc []byte, root ed25519.PublicKey, minVersion uint64) (*TrustRegistry, error) {
	if len(root) != ed25519.PublicKeySize {
		return nil, errors.New("invalid root public key")
	}
	_, payload, sig, err := openEnvelope(doc, RegistryFormat)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(root, signedMessage(registryDomain, payload), sig) {
		return nil, ErrBadSignature
	}
	var r TrustRegistry
	if err := strictUnmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("%w: registry payload", ErrMalformed)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.Version < minVersion {
		return nil, ErrRollback
	}
	return &r, nil
}

// IsRegistry tells a trust registry from a license, unverified: the format
// of the envelope only.
func IsRegistry(doc []byte) bool {
	_, _, _, err := openEnvelope(doc, RegistryFormat)
	return err == nil
}

func (r *TrustRegistry) validate() error {
	if r.Version == 0 {
		return errors.New("registry version must be >= 1")
	}
	seen := map[string]bool{}
	for _, k := range r.Keys {
		if !idPattern.MatchString(k.Kid) || seen[k.Kid] {
			return fmt.Errorf("registry: invalid or duplicate kid %q", k.Kid)
		}
		seen[k.Kid] = true
		pub, err := b64.DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("registry: invalid public key for %q", k.Kid)
		}
		if !k.NotAfter.After(k.NotBefore) {
			return fmt.Errorf("registry: invalid validity window for %q", k.Kid)
		}
	}
	return nil
}

func (r *TrustRegistry) key(kid string) (ed25519.PublicKey, TrustedKey, bool) {
	if slices.Contains(r.RevokedKids, kid) {
		return nil, TrustedKey{}, false
	}
	for _, k := range r.Keys {
		if k.Kid == kid {
			pub, err := b64.DecodeString(k.PublicKey)
			if err != nil {
				return nil, TrustedKey{}, false
			}
			return ed25519.PublicKey(pub), k, true
		}
	}
	return nil, TrustedKey{}, false
}
