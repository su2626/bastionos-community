// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/openbao/openbao/api/v2"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// Transit encrypts small values with a named key of the Transit engine. The
// key is created on first use when it does not exist (the control plane's
// policy allows update on keys/<name>); OpenBao never returns it.
type Transit struct {
	c   *openbao.Client
	key string

	mu    sync.Mutex
	ready bool
}

// NewTransit returns the Transit key name (aes256-gcm96) on an authenticated
// client.
func NewTransit(c *openbao.Client, key string) *Transit { return &Transit{c: c, key: key} }

func (t *Transit) path(op string) string { return t.c.TransitMount() + "/" + op + "/" + t.key }

// ensureKey creates the key if it does not exist yet.
func (t *Transit) ensureKey(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ready {
		return nil
	}
	l := t.c.API().Logical()
	s, err := l.ReadWithContext(ctx, t.path("keys"))
	if err != nil {
		return scrub("read key", err)
	}
	if s == nil {
		if _, err := l.WriteWithContext(ctx, t.path("keys"), map[string]any{"type": "aes256-gcm96"}); err != nil {
			return scrub("create key", err)
		}
	}
	t.ready = true
	return nil
}

// Encrypt returns the ciphertext ("vault:vN:…") of plaintext.
func (t *Transit) Encrypt(ctx context.Context, plaintext []byte) (string, error) {
	if err := t.ensureKey(ctx); err != nil {
		return "", err
	}
	s, err := t.c.API().Logical().WriteWithContext(ctx, t.path("encrypt"), map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString(plaintext),
	})
	if err != nil {
		return "", scrub("encrypt", err)
	}
	ct, _ := dataString(s, "ciphertext")
	if !strings.HasPrefix(ct, "vault:v") {
		return "", errors.New("openbao encrypt: no ciphertext")
	}
	return ct, nil
}

// ErrUndecryptable is returned when OpenBao refuses a ciphertext as
// invalid (as opposed to being unreachable).
var ErrUndecryptable = errors.New("openbao decrypt: ciphertext refused")

// Decrypt returns the plaintext of ciphertext.
func (t *Transit) Decrypt(ctx context.Context, ciphertext string) ([]byte, error) {
	s, err := t.c.API().Logical().WriteWithContext(ctx, t.path("decrypt"), map[string]any{"ciphertext": ciphertext})
	var resp *api.ResponseError
	if errors.As(err, &resp) && resp.StatusCode == http.StatusBadRequest {
		return nil, ErrUndecryptable
	}
	if err != nil {
		return nil, scrub("decrypt", err)
	}
	b64, ok := dataString(s, "plaintext")
	if !ok {
		return nil, errors.New("openbao decrypt: no plaintext")
	}
	pt, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("openbao decrypt: malformed plaintext")
	}
	return pt, nil
}

func dataString(s *api.Secret, k string) (string, bool) {
	if s == nil || s.Data == nil {
		return "", false
	}
	v, ok := s.Data[k].(string)
	return v, ok
}
