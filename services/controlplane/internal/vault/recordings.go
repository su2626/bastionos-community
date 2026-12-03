// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"

	"github.com/openbao/openbao/api/v2"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// RecordingKeys manages the Transit key of recordings (ADR-0023): derived,
// so that each organization's data keys come from a key of its own. The
// control plane creates it and decrypts data keys for a replay; gateways
// only obtain new data keys.
type RecordingKeys struct {
	c *openbao.Client

	mu    sync.Mutex
	ready bool
}

// NewRecordingKeys returns the recording key manager on an authenticated
// client.
func NewRecordingKeys(c *openbao.Client) *RecordingKeys { return &RecordingKeys{c: c} }

func (r *RecordingKeys) path(op string) string {
	return r.c.TransitMount() + "/" + op + "/" + openbao.TransitKeyRecordings
}

// ErrKeyNotDerived means the recording key exists but was created without
// derivation (by hand): organizations would share data key material.
var ErrKeyNotDerived = errors.New("openbao: the recordings Transit key must be created with derived=true")

// EnsureKey creates the recording key (aes256-gcm96, derived) when it does
// not exist, and refuses one that is not derived.
func (r *RecordingKeys) EnsureKey(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready {
		return nil
	}
	l := r.c.API().Logical()
	s, err := l.ReadWithContext(ctx, r.path("keys"))
	if err != nil {
		return scrub("read recording key", err)
	}
	if s == nil {
		if _, err := l.WriteWithContext(ctx, r.path("keys"), map[string]any{"type": "aes256-gcm96", "derived": true}); err != nil {
			return scrub("create recording key", err)
		}
	} else if d, _ := s.Data["derived"].(bool); !d {
		return ErrKeyNotDerived
	}
	r.ready = true
	return nil
}

// DecryptKey returns the plaintext data key of a recording of org.
func (r *RecordingKeys) DecryptKey(ctx context.Context, org, ciphertext string) ([]byte, error) {
	s, err := r.c.API().Logical().WriteWithContext(ctx, r.path("decrypt"), map[string]any{
		"ciphertext": ciphertext, "context": openbao.RecordingContext(org),
	})
	var resp *api.ResponseError
	if errors.As(err, &resp) && resp.StatusCode == http.StatusBadRequest {
		return nil, ErrUndecryptable
	}
	if err != nil {
		return nil, scrub("decrypt recording key", err)
	}
	b64, ok := dataString(s, "plaintext")
	if !ok {
		return nil, errors.New("openbao decrypt: no plaintext")
	}
	pt, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(pt) != 32 {
		return nil, errors.New("openbao decrypt: malformed data key")
	}
	return pt, nil
}
