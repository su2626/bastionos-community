// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/openbao/openbao/api/v2"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// CheckpointSigner signs audit chain checkpoints with the Ed25519 Transit
// key audit-checkpoints (ADR-0054). The key is created on first use;
// OpenBao never returns its private part.
type CheckpointSigner struct {
	c *openbao.Client

	mu    sync.Mutex
	ready bool
}

// NewCheckpointSigner returns the signer on an authenticated client.
func NewCheckpointSigner(c *openbao.Client) *CheckpointSigner { return &CheckpointSigner{c: c} }

func (s *CheckpointSigner) path(op string) string {
	return s.c.TransitMount() + "/" + op + "/" + openbao.TransitKeyAuditCheckpoints
}

// ErrNotEd25519 means the audit-checkpoints key exists with another type.
var ErrNotEd25519 = errors.New("openbao: the audit-checkpoints Transit key must be of type ed25519")

func (s *CheckpointSigner) ensureKey(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready {
		return nil
	}
	l := s.c.API().Logical()
	sec, err := l.ReadWithContext(ctx, s.path("keys"))
	if err != nil {
		return scrub("read audit signing key", err)
	}
	if sec == nil {
		if _, err := l.WriteWithContext(ctx, s.path("keys"), map[string]any{"type": "ed25519"}); err != nil {
			return scrub("create audit signing key", err)
		}
	} else if t, _ := sec.Data["type"].(string); t != "ed25519" {
		return ErrNotEd25519
	}
	s.ready = true
	return nil
}

// Sign returns the signature of msg and the version of the key that made
// it.
func (s *CheckpointSigner) Sign(ctx context.Context, msg []byte) ([]byte, int, error) {
	if err := s.ensureKey(ctx); err != nil {
		return nil, 0, err
	}
	sec, err := s.c.API().Logical().WriteWithContext(ctx, s.path("sign"), map[string]any{
		"input": base64.StdEncoding.EncodeToString(msg),
	})
	if err != nil {
		return nil, 0, scrub("sign", err)
	}
	v, _ := dataString(sec, "signature")
	return parseSignature(v)
}

// parseSignature reads "vault:vN:base64".
func parseSignature(v string) ([]byte, int, error) {
	parts := strings.SplitN(v, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return nil, 0, errors.New("openbao sign: no signature")
	}
	n, err := strconv.Atoi(parts[1][1:])
	if err != nil || n < 1 {
		return nil, 0, errors.New("openbao sign: malformed key version")
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, 0, errors.New("openbao sign: malformed signature")
	}
	return sig, n, nil
}

// PublicKeys returns the public keys of every version of the key.
func (s *CheckpointSigner) PublicKeys(ctx context.Context) (map[int]ed25519.PublicKey, error) {
	if err := s.ensureKey(ctx); err != nil {
		return nil, err
	}
	sec, err := s.c.API().Logical().ReadWithContext(ctx, s.path("keys"))
	if err != nil {
		return nil, scrub("read audit signing key", err)
	}
	if sec == nil || sec.Data == nil {
		return nil, errors.New("openbao: audit signing key missing")
	}
	return parsePublicKeys(sec.Data["keys"])
}

func parsePublicKeys(raw any) (map[int]ed25519.PublicKey, error) {
	versions, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("openbao: audit signing key has no versions")
	}
	out := make(map[int]ed25519.PublicKey, len(versions))
	for v, k := range versions {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("openbao: key version %q", v)
		}
		m, _ := k.(map[string]any)
		b64, _ := m["public_key"].(string)
		pub, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("openbao: public key of version %d", n)
		}
		out[n] = pub
	}
	return out, nil
}

// CheckpointAnchors keeps, for each organization, the sequence number and
// hash of the latest audit event signed, in KV outside the database
// (ADR-0054): the signer refuses to sign a chain that no longer holds it.
type CheckpointAnchors struct{ c *openbao.Client }

// NewCheckpointAnchors returns the anchors on an authenticated client.
func NewCheckpointAnchors(c *openbao.Client) *CheckpointAnchors { return &CheckpointAnchors{c: c} }

func anchorPath(org uuid.UUID) string {
	return "orgs/" + store.SystemOrgID.String() + "/audit-anchors/" + org.String()
}

// Get returns org's anchor; ok is false when it has none yet.
func (a *CheckpointAnchors) Get(ctx context.Context, org uuid.UUID) (seq int64, hash []byte, ok bool, err error) {
	s, err := a.c.KV().Get(ctx, anchorPath(org))
	if errors.Is(err, api.ErrSecretNotFound) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, scrub("read audit anchor", err)
	}
	if s == nil || s.Data == nil {
		return 0, nil, false, nil
	}
	n, _ := s.Data["seq"].(string)
	seq, err = strconv.ParseInt(n, 10, 64)
	h, _ := s.Data["hash"].(string)
	hash, herr := hex.DecodeString(h)
	if err != nil || herr != nil || seq < 1 || len(hash) != 32 {
		return 0, nil, false, errors.New("openbao: malformed audit anchor")
	}
	return seq, hash, true, nil
}

// Put records org's anchor.
func (a *CheckpointAnchors) Put(ctx context.Context, org uuid.UUID, seq int64, hash []byte) error {
	_, err := a.c.KV().Put(ctx, anchorPath(org), map[string]any{"seq": strconv.FormatInt(seq, 10), "hash": hex.EncodeToString(hash)})
	return scrub("write audit anchor", err)
}

func retentionPath(org uuid.UUID) string {
	return "orgs/" + store.SystemOrgID.String() + "/audit-retention/" + org.String()
}

// Retained returns the first event of org that audit retention kept
// (ADR-0063), 0 when nothing was purged.
func (a *CheckpointAnchors) Retained(ctx context.Context, org uuid.UUID) (int64, error) {
	s, err := a.c.KV().Get(ctx, retentionPath(org))
	if errors.Is(err, api.ErrSecretNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, scrub("read audit retention mark", err)
	}
	if s == nil || s.Data == nil {
		return 0, nil
	}
	n, _ := s.Data["first"].(string)
	first, err := strconv.ParseInt(n, 10, 64)
	if err != nil || first < 1 {
		return 0, errors.New("openbao: malformed audit retention mark")
	}
	return first, nil
}

// Retain records first as the first event of org that retention keeps;
// a lower value than the one recorded is ignored.
func (a *CheckpointAnchors) Retain(ctx context.Context, org uuid.UUID, first int64) error {
	cur, err := a.Retained(ctx, org)
	if err != nil {
		return err
	}
	if first <= cur {
		return nil
	}
	_, err = a.c.KV().Put(ctx, retentionPath(org), map[string]any{"first": strconv.FormatInt(first, 10)})
	return scrub("write audit retention mark", err)
}
