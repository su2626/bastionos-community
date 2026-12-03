// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

func localSealer(t *testing.T, fill byte) *LocalSealer {
	t.Helper()
	l, err := NewLocalSealer(bytes.Repeat([]byte{fill}, LocalKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLocalSealer(t *testing.T) {
	ctx := context.Background()
	l := localSealer(t, 1)
	pt := []byte("user id and seed")
	ct, err := l.Encrypt(ctx, pt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, LocalPrefix) || strings.Contains(ct, base64.StdEncoding.EncodeToString(pt)) {
		t.Fatalf("ciphertext %q", ct)
	}
	again, _ := l.Encrypt(ctx, pt)
	if again == ct {
		t.Fatal("two encryptions gave the same ciphertext (nonce reused)")
	}
	got, err := l.Decrypt(ctx, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("decrypt = %q, %v", got, err)
	}

	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(ct, LocalPrefix))
	flipped := bytes.Clone(raw)
	flipped[len(flipped)-1] ^= 1
	for name, bad := range map[string]string{
		"other key":  func() string { c, _ := localSealer(t, 2).Encrypt(ctx, pt); return c }(),
		"altered":    LocalPrefix + base64.StdEncoding.EncodeToString(flipped),
		"truncated":  LocalPrefix + base64.StdEncoding.EncodeToString(raw[:10]),
		"not base64": LocalPrefix + "%%%",
		"no prefix":  strings.TrimPrefix(ct, LocalPrefix),
		"transit":    "vault:v1:abcd",
	} {
		if _, err := l.Decrypt(ctx, bad); !errors.Is(err, vault.ErrUndecryptable) {
			t.Errorf("%s: err = %v, want ErrUndecryptable", name, err)
		}
	}
}

func TestParseLocalKey(t *testing.T) {
	k, err := ParseLocalKey(strings.Repeat("ab", LocalKeyBytes) + "\n")
	if err != nil || len(k) != LocalKeyBytes || k[0] != 0xab {
		t.Fatalf("key = %x, %v", k, err)
	}
	for _, bad := range []string{"", strings.Repeat("ab", 16), strings.Repeat("zz", LocalKeyBytes), strings.Repeat("ab", LocalKeyBytes+1)} {
		if _, err := ParseLocalKey(bad); err == nil {
			t.Errorf("ParseLocalKey(%q) accepted", bad)
		}
	}
	if _, err := NewLocalSealer(make([]byte, 16)); err == nil {
		t.Error("a 128-bit key was accepted")
	}
}

// Seeds sealed by Transit before the switch to a local key keep opening
// while OpenBao is configured; new seeds are sealed by the primary.
func TestSealersOpenByPrefix(t *testing.T) {
	ctx := context.Background()
	local := localSealer(t, 1)
	transit := &fakeSeal{}
	both := &Sealers{Primary: local, Local: local, Transit: transit}
	fromTransit, _ := transit.Encrypt(ctx, []byte("old"))
	fromLocal, _ := both.Encrypt(ctx, []byte("new"))
	if !strings.HasPrefix(fromLocal, LocalPrefix) {
		t.Fatalf("primary not used: %q", fromLocal)
	}
	for ct, want := range map[string]string{fromTransit: "old", fromLocal: "new"} {
		if got, err := both.Decrypt(ctx, ct); err != nil || string(got) != want {
			t.Errorf("decrypt %q = %q, %v", ct, got, err)
		}
	}
	if _, err := both.Decrypt(ctx, "other:x"); !errors.Is(err, vault.ErrUndecryptable) {
		t.Errorf("unknown prefix: %v", err)
	}

	onlyLocal := &Sealers{Primary: local, Local: local}
	if _, err := onlyLocal.Decrypt(ctx, fromTransit); err == nil || errors.Is(err, vault.ErrUndecryptable) {
		t.Errorf("transit seed without OpenBao: err = %v, want unavailable", err)
	}
	onlyTransit := &Sealers{Primary: transit, Transit: transit}
	if _, err := onlyTransit.Decrypt(ctx, fromLocal); err == nil || errors.Is(err, vault.ErrUndecryptable) {
		t.Errorf("local seed without the key: err = %v, want unavailable", err)
	}
}
