// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"crypto/ed25519"
	"errors"
)

// rootKeys are the offline root public keys trusted by this release, by kid
// (base64url, 32 bytes). Only they can sign a trust registry.
//
// root-2026 comes from the root key ceremony of 2026-11-27 (ADR-0013): its
// private half was generated and stays offline. A new root is added here, in
// a release, never read from configuration.
var rootKeys = map[string]string{
	"root-2026": "6fUBuSaPXIU2E5mcHCSm2Tb5QEyySQDs-UazrYYPg40",
}

// ErrUntrustedRoot is returned when a registry is signed by a root that this
// release does not know.
var ErrUntrustedRoot = errors.New("trust registry signed by an unknown root")

// RootKey returns the compiled-in root public key named kid.
func RootKey(kid string) (ed25519.PublicKey, bool) {
	s, ok := rootKeys[kid]
	if !ok {
		return nil, false
	}
	pub, err := b64.DecodeString(s)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(pub), true
}

// VerifyTrustedRegistry verifies a registry against the compiled-in root
// named by its kid, with the rollback protection of VerifyRegistry.
func VerifyTrustedRegistry(doc []byte, minVersion uint64) (*TrustRegistry, error) {
	env, _, _, err := openEnvelope(doc, RegistryFormat)
	if err != nil {
		return nil, err
	}
	root, ok := RootKey(env.Kid)
	if !ok {
		return nil, ErrUntrustedRoot
	}
	return VerifyRegistry(doc, root, minVersion)
}
