// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Recording data keys (EP-SSH-04, ADR-0023). The Transit key "recordings"
// is derived: each organization's data keys come from a key of its own,
// selected by the derivation context (the organization ID). A gateway gets
// a fresh data key in plaintext and as Transit ciphertext; it encrypts the
// recording with the plaintext, forgets it, and keeps only the ciphertext,
// which only the control plane can decrypt for a replay.

// DataKey is a recording data key. Plaintext is secret: it is never logged
// and the caller clears it when the recording ends.
type DataKey struct {
	Plaintext  []byte
	Ciphertext string // "vault:vN:…"
	Context    string // base64 derivation context
}

// RecordingContext is the Transit derivation context of an organization.
func RecordingContext(org string) string { return base64.StdEncoding.EncodeToString([]byte(org)) }

// RecordingDataKey returns a new 256-bit data key for a recording of org.
func (c *Client) RecordingDataKey(ctx context.Context, org string) (DataKey, error) {
	dctx := RecordingContext(org)
	s, err := c.api.Logical().WriteWithContext(ctx, c.cfg.TransitMount+"/datakey/plaintext/"+TransitKeyRecordings,
		map[string]any{"bits": 256, "context": dctx})
	if err != nil {
		return DataKey{}, fmt.Errorf("openbao recording data key: %w", scrub(err))
	}
	if s == nil || s.Data == nil {
		return DataKey{}, errors.New("openbao: no data key")
	}
	ct, _ := s.Data["ciphertext"].(string)
	pt64, _ := s.Data["plaintext"].(string)
	pt, err := base64.StdEncoding.DecodeString(pt64)
	if err != nil || len(pt) != 32 || !strings.HasPrefix(ct, "vault:v") {
		return DataKey{}, errors.New("openbao: malformed data key")
	}
	return DataKey{Plaintext: pt, Ciphertext: ct, Context: dctx}, nil
}
