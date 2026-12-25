// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The bind password serves only the servers and the account it was typed
// for: another server or account drops it, and nothing binds until it is
// typed again. Any other setting keeps it.
func TestBindPasswordStaysWithItsServers(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	dials := 0
	s.Dial = func(context.Context, Directory, string) (Source, error) {
		dials++
		return funcSource(func(context.Context) (Snapshot, error) { return Snapshot{}, nil }), nil
	}
	update := func(name string, c Config, kept bool) {
		t.Helper()
		if err := s.SetBindSecret(ctx, org, id, "pw"); err != nil {
			t.Fatal(err)
		}
		d, err := s.Update(ctx, org, id, c)
		if err != nil || d.HasBindSecret != kept {
			t.Fatalf("%s: password kept %v, want %v (%v)", name, d.HasBindSecret, kept, err)
		}
	}
	two := []string{"ldaps://ldap2.invalid"}
	update("a new fallback", Config{FallbackURLs: &two}, false)
	update("the same fallback and another base", Config{FallbackURLs: &two, UserBaseDN: ptr("dc=y"), SyncIntervalMinutes: ptr(30), Status: ptr("active")}, true)
	update("the certificate authority", Config{CAPEM: ptr(selfSignedPEM(t))}, true)
	swapped := []string{"ldaps://LDAP.invalid"}
	update("the same servers in another order", Config{URL: ptr("ldaps://ldap2.invalid"), FallbackURLs: &swapped}, true)
	none := []string{}
	update("one server less", Config{FallbackURLs: &none}, true)
	update("the same account", Config{BindDN: ptr("cn=a")}, true)
	update("another account", Config{BindDN: ptr("cn=b")}, false)
	update("another server", Config{URL: ptr("ldaps://elsewhere.invalid")}, false)

	run, err := s.Sync(ctx, org, id, Options{})
	if err != nil || run.Status != RunFailed || dials != 0 {
		t.Fatalf("run without the password: %+v %v, %d connections", run, err, dials)
	}
}

// A directory is never on the link (where cloud metadata services
// answer), the unspecified address or a multicast one, whatever its name
// resolves to; private addresses and the loopback stay possible.
func TestDialRefusesAddressesNoDirectoryHas(t *testing.T) {
	for server, refused := range map[string]bool{
		"ldaps://169.254.169.254": true, "ldaps://0.0.0.0:1": true, "ldaps://224.0.0.1": true,
		"ldaps://127.0.0.1:1": false,
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := DialLDAP(ctx, Directory{URL: server, BindDN: "cn=a"}, "pw")
		cancel()
		if err == nil || strings.Contains(failure(err), "address refused") != refused {
			t.Errorf("%s: %v", server, err)
		}
	}
}
