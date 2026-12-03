// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"errors"
	"slices"
	"testing"
)

// Fallback servers are stored, read back, changed and emptied; an invalid
// list changes nothing; switching to StartTLS needs fallbacks that use it.
func TestFallbackServersAreStored(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	d, err := s.Get(ctx, org, id)
	if err != nil || d.FallbackURLs == nil || len(d.FallbackURLs) != 0 {
		t.Fatalf("new directory: %q %v", d.FallbackURLs, err)
	}
	two := []string{"ldaps://ldap2.invalid", "ldaps://10.0.0.9:6636"}
	if d, err = s.Update(ctx, org, id, Config{FallbackURLs: &two}); err != nil || !slices.Equal(d.FallbackURLs, two) {
		t.Fatalf("update: %q %v", d.FallbackURLs, err)
	}
	if d, err = s.Get(ctx, org, id); err != nil || !slices.Equal(d.FallbackURLs, two) ||
		!slices.Equal(d.servers(), []string{"ldaps://ldap.invalid", "ldaps://ldap2.invalid", "ldaps://10.0.0.9:6636"}) {
		t.Fatalf("read back: %q %v", d.FallbackURLs, err)
	}
	bad := []string{"ldap://ldap3.invalid"}
	if _, err := s.Update(ctx, org, id, Config{FallbackURLs: &bad}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("plaintext fallback: %v", err)
	}
	// The primary moves to StartTLS: its ldaps:// fallbacks no longer fit.
	if _, err := s.Update(ctx, org, id, Config{URL: ptr("ldap://ldap.invalid"), StartTLS: ptr(true)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("StartTLS with ldaps:// fallbacks: %v", err)
	}
	none := []string{}
	if d, err = s.Update(ctx, org, id, Config{FallbackURLs: &none}); err != nil || len(d.FallbackURLs) != 0 {
		t.Fatalf("emptied: %q %v", d.FallbackURLs, err)
	}
	if (Config{FallbackURLs: &none}).fields()[0] != "fallback_urls" {
		t.Error("the audit trail does not name fallback_urls")
	}
}
