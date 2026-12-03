// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package o5logon

import (
	"crypto/rand"
	"strings"
	"testing"
)

// TestRoundTrip signs in with Answer to a Server, as the gateway's two
// sides do, with a password longer than 30 bytes.
func TestRoundTrip(t *testing.T) {
	password := "bdt_" + strings.Repeat("x7", 40)
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key, err := Key12C(password, salt, Iterations)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(key, salt)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	a, err := Answer(c, password)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Password(a.SessionKey, a.Password)
	if err != nil || got != password {
		t.Fatalf("password %q, %v", got, err)
	}
	resp, err := s.Response()
	if err != nil {
		t.Fatal(err)
	}
	if !CheckServerResponse(a.Combo, resp) {
		t.Fatal("server response not accepted")
	}
	// Another password does not decrypt.
	b, _ := Answer(c, "wrong")
	if got, err := s.Password(b.SessionKey, b.Password); err == nil && got == password {
		t.Fatal("wrong password accepted")
	}
}
