// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func replaceKid(t *testing.T, doc []byte, kid string) []byte {
	t.Helper()
	var env Envelope
	if err := json.Unmarshal(doc, &env); err != nil {
		t.Fatal(err)
	}
	env.Kid = kid
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type vectorFile struct {
	RootPublicKey string          `json:"root_public_key"`
	Registry      json.RawMessage `json:"registry"`
	Cases         []struct {
		Name    string          `json:"name"`
		License json.RawMessage `json:"license"`
	} `json:"cases"`
}

func readVectors(t *testing.T) (vectorFile, map[string][]byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	lic := map[string][]byte{}
	for _, c := range v.Cases {
		lic[c.Name] = c.License
	}
	return v, lic
}

func TestInspect(t *testing.T) {
	v, lic := readVectors(t)
	root, err := ParsePublicKey(v.RootPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// Three days after not_after, inside the seven days of grace.
	now := time.Date(2027, 11, 20, 0, 0, 0, 0, time.UTC)
	got, err := Inspect(v.Registry, lic["pro-active"], root, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusGrace || got.LicenseID != "lic-0001" || got.Edition != EditionPro ||
		got.TotalPrivilegedUsers != 20 || got.RegistryVersion != 3 || len(got.Modules) != 2 ||
		!got.GraceUntil.Equal(time.Date(2027, 11, 24, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("inspection: %+v", got)
	}

	for name, tc := range map[string]struct {
		reg, lic []byte
		root     ed25519.PublicKey
		min      uint64
		want     error
	}{
		"revoked":     {v.Registry, lic["revoked"], root, 0, ErrRevoked},
		"unknown kid": {v.Registry, lic["unknown-kid"], root, 0, ErrUnknownKey},
		// The test vectors' root-2026 is not the root of the ceremony
		// compiled in under that kid: refused.
		"compiled root":       {v.Registry, lic["pro-active"], nil, 0, ErrBadSignature},
		"rollback":            {v.Registry, lic["pro-active"], root, 4, ErrRollback},
		"license as registry": {lic["pro-active"], lic["pro-active"], root, 0, ErrMalformed},
		"registry as license": {v.Registry, v.Registry, root, 0, ErrMalformed},
	} {
		if _, err := Inspect(tc.reg, tc.lic, tc.root, tc.min, now); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if _, err := ParsePublicKey("AAAA"); err == nil {
		t.Error("short public key accepted")
	}
}

func TestReadDocument(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.json")
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(ok, bytes.Repeat([]byte(" "), maxDocumentSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxDocumentSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadDocument(ok); err != nil || len(b) != maxDocumentSize {
		t.Fatalf("64 KiB: %d %v", len(b), err)
	}
	if _, err := ReadDocument(big); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("over 64 KiB: %v", err)
	}
	if _, err := ReadDocument(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file")
	}
}
