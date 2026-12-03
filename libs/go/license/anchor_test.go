// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestTrustedRegistry(t *testing.T) {
	doc, err := signRegistry(ctx, registry(3), "root-2026", signer())
	if err != nil {
		t.Fatal(err)
	}
	saved := rootKeys
	t.Cleanup(func() { rootKeys = saved })
	rootKeys = map[string]string{}
	// Without a compiled root every registry is refused, so every
	// installation runs Community.
	if _, err := VerifyTrustedRegistry(doc, 0); !errors.Is(err, ErrUntrustedRoot) {
		t.Fatalf("no compiled root: %v", err)
	}

	rootKeys = map[string]string{"root-2026": b64.EncodeToString(rootKey.Public().(ed25519.PublicKey))}
	reg, err := VerifyTrustedRegistry(doc, 0)
	if err != nil || reg.Version != 3 {
		t.Fatalf("compiled root: %v %v", reg, err)
	}
	if _, err := VerifyTrustedRegistry(doc, 4); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	// A registry signed by another key under the root's kid.
	forged, _ := signRegistry(ctx, registry(5), "rogue", signer())
	forged = replaceKid(t, forged, "root-2026")
	if _, err := VerifyTrustedRegistry(forged, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged registry: %v", err)
	}
	// A root that is not compiled in.
	other, _ := signRegistry(ctx, registry(5), "op-2026-11", signer())
	if _, err := VerifyTrustedRegistry(other, 0); !errors.Is(err, ErrUntrustedRoot) {
		t.Fatalf("unknown root: %v", err)
	}
	rootKeys = map[string]string{"root-2026": "not-a-key"}
	if _, err := VerifyTrustedRegistry(doc, 0); !errors.Is(err, ErrUntrustedRoot) {
		t.Fatalf("invalid compiled root: %v", err)
	}
}

// TestShippedRoot: the root of the ceremony is a valid ed25519 public key.
func TestShippedRoot(t *testing.T) {
	if _, ok := RootKey("root-2026"); !ok {
		t.Fatal("root-2026 is not a valid public key")
	}
}
