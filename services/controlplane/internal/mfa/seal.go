// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mfa

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// LocalPrefix starts the ciphertexts of LocalSealer.
const LocalPrefix = "local:v1:"

// localAAD binds a ciphertext to its purpose: the same key used elsewhere
// would not open a seed, and the reverse.
var localAAD = []byte("bastionos/mfa-seed/v1")

// LocalKeyBytes is the size of the local seed key (AES-256).
const LocalKeyBytes = 32

// LocalSealer encrypts seeds with AES-256-GCM (Go's standard library) under
// a key read from a file the operator provides (ADR-0022, amended): second
// factors work without OpenBao. A copy of the database alone reveals no
// seed; the key never reaches the database, the logs or the API.
type LocalSealer struct{ aead cipher.AEAD }

// ParseLocalKey decodes the key file's content: 64 hexadecimal characters
// (32 random bytes), as written by scripts/dev-secrets.sh or
// `openssl rand -hex 32`.
func ParseLocalKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) != 2*LocalKeyBytes {
		return nil, fmt.Errorf("mfa seed key: want %d hexadecimal characters", 2*LocalKeyBytes)
	}
	k, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("mfa seed key: not hexadecimal")
	}
	return k, nil
}

// NewLocalSealer returns a sealer for a 32-byte key.
func NewLocalSealer(key []byte) (*LocalSealer, error) {
	if len(key) != LocalKeyBytes {
		return nil, fmt.Errorf("mfa seed key: want %d bytes", LocalKeyBytes)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	return &LocalSealer{aead: g}, nil
}

// Encrypt returns "local:v1:" and base64(nonce || ciphertext).
func (l *LocalSealer) Encrypt(_ context.Context, plaintext []byte) (string, error) {
	nonce := make([]byte, l.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := l.aead.Seal(nonce, nonce, plaintext, localAAD)
	return LocalPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt opens a ciphertext of Encrypt. A ciphertext that does not open
// (another key, altered, truncated) is vault.ErrUndecryptable.
func (l *LocalSealer) Decrypt(_ context.Context, ciphertext string) ([]byte, error) {
	raw, ok := strings.CutPrefix(ciphertext, LocalPrefix)
	if !ok {
		return nil, vault.ErrUndecryptable
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	n := l.aead.NonceSize()
	if err != nil || len(b) < n+l.aead.Overhead() {
		return nil, vault.ErrUndecryptable
	}
	pt, err := l.aead.Open(nil, b[:n], b[n:], localAAD)
	if err != nil {
		return nil, vault.ErrUndecryptable
	}
	return pt, nil
}

// Sealers encrypts new seeds with Primary and opens each stored seed with
// the sealer of its prefix, so that seeds sealed by OpenBao Transit before
// the switch to a local key keep working while OpenBao is configured.
type Sealers struct {
	Primary Sealer
	Local   *LocalSealer // opens "local:" ciphertexts; may be nil
	Transit Sealer       // opens "vault:" ciphertexts; may be nil
}

// Encrypt seals with Primary.
func (s *Sealers) Encrypt(ctx context.Context, plaintext []byte) (string, error) {
	return s.Primary.Encrypt(ctx, plaintext)
}

// errNoSealer: a stored seed was sealed by a sealer that is not configured
// any more (OpenBao removed, local key missing).
var errNoSealer = errors.New("the sealer of this seed is not configured")

// Decrypt opens ciphertext with the sealer its prefix names.
func (s *Sealers) Decrypt(ctx context.Context, ciphertext string) ([]byte, error) {
	switch {
	case strings.HasPrefix(ciphertext, "local:"):
		if s.Local == nil {
			return nil, errNoSealer
		}
		return s.Local.Decrypt(ctx, ciphertext)
	case strings.HasPrefix(ciphertext, "vault:"):
		if s.Transit == nil {
			return nil, errNoSealer
		}
		return s.Transit.Decrypt(ctx, ciphertext)
	}
	return nil, vault.ErrUndecryptable
}
