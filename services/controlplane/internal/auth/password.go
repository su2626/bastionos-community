// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (RFC 9106 §4, second recommended option).
type params struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
}

var current = params{memory: 64 * 1024, time: 3, threads: 4}

const (
	saltLen = 16
	keyLen  = 32
	// Hashes accepted from storage are bounded so a tampered row cannot
	// make a login allocate unbounded memory or CPU.
	maxMemory = 1 << 20 // 1 GiB
	maxTime   = 16
)

// Password policy bounds (NIST SP 800-63B).
const (
	MinPasswordLength = 12
	MaxPasswordLength = 256
)

// Policy errors. They describe the rule, never the password.
var (
	ErrPasswordTooShort = fmt.Errorf("password must have at least %d characters", MinPasswordLength)
	ErrPasswordTooLong  = fmt.Errorf("password must have at most %d characters", MaxPasswordLength)
	ErrPasswordEncoding = errors.New("password must be valid UTF-8 without control characters")
	ErrPasswordUsername = errors.New("password must differ from the username")
	ErrPasswordCommon   = errors.New("password is too common")
	// ErrBusy is returned when no hashing slot frees up in time.
	ErrBusy = errors.New("authentication is busy, retry later")
)

//go:embed common-passwords.txt
var commonPasswordsFile string

var commonPasswords = func() map[string]struct{} {
	m := map[string]struct{}{}
	for _, l := range strings.Split(commonPasswordsFile, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[strings.ToLower(l)] = struct{}{}
		}
	}
	return m
}()

// CheckPolicy validates a new password for username.
func CheckPolicy(username, password string) error {
	if !utf8.ValidString(password) {
		return ErrPasswordEncoding
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return ErrPasswordEncoding
		}
	}
	n := utf8.RuneCountInString(password)
	switch {
	case n < MinPasswordLength:
		return ErrPasswordTooShort
	case n > MaxPasswordLength:
		return ErrPasswordTooLong
	case strings.EqualFold(password, username):
		return ErrPasswordUsername
	}
	if _, ok := commonPasswords[strings.ToLower(password)]; ok {
		return ErrPasswordCommon
	}
	return nil
}

// hasher bounds concurrent Argon2id computations: each one holds
// params.memory of RAM.
type hasher struct {
	slots chan struct{}
	wait  time.Duration
}

func newHasher(concurrency int, wait time.Duration) *hasher {
	return &hasher{slots: make(chan struct{}, concurrency), wait: wait}
}

func (h *hasher) acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, nil
	case <-t.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hash returns the PHC string of password with the current parameters.
func (h *hasher) hash(ctx context.Context, password string) (string, error) {
	release, err := h.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, current.time, current.memory, current.threads, keyLen)
	return encodePHC(current, salt, key), nil
}

// verify reports whether password matches encoded, and whether the hash
// should be replaced because its parameters are weaker than the current
// ones. A malformed hash never matches.
func (h *hasher) verify(ctx context.Context, encoded, password string) (ok, rehash bool, err error) {
	p, salt, key, perr := decodePHC(encoded)
	if perr != nil {
		// Still spend the normal cost, so a corrupt row is not observable.
		p, salt, key = current, make([]byte, saltLen), make([]byte, keyLen)
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return false, false, err
	}
	defer release()
	got := argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, uint32(len(key))) //nolint:gosec // decodePHC bounds len(key) to 64
	ok = subtle.ConstantTimeCompare(got, key) == 1 && perr == nil
	rehash = ok && (p.memory < current.memory || p.time < current.time || p.threads < current.threads || len(key) < keyLen)
	return ok, rehash, nil
}

var b64 = base64.RawStdEncoding

func encodePHC(p params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.memory, p.time, p.threads,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

var errHashFormat = errors.New("unsupported password hash")

func decodePHC(s string) (params, []byte, []byte, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return params{}, nil, nil, errHashFormat
	}
	var p params
	var threads uint32
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &threads); err != nil || n != 3 ||
		fmt.Sprintf("m=%d,t=%d,p=%d", p.memory, p.time, threads) != parts[3] {
		return params{}, nil, nil, errHashFormat
	}
	if p.memory < 8*threads || p.memory > maxMemory || p.time < 1 || p.time > maxTime || threads < 1 || threads > 255 {
		return params{}, nil, nil, errHashFormat
	}
	p.threads = uint8(threads)
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return params{}, nil, nil, errHashFormat
	}
	return p, salt, key, nil
}
