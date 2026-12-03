// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestOpenBaoKV runs against a real OpenBao with the shipped control plane
// policy (scripts/openbao-integration.sh sets BASTION_TEST_OPENBAO=1 and
// the BASTION_OPENBAO_* variables).
func TestOpenBaoKV(t *testing.T) {
	if os.Getenv("BASTION_TEST_OPENBAO") != "1" {
		t.Skip("set BASTION_TEST_OPENBAO=1 with a reachable OpenBao (scripts/openbao-integration.sh)")
	}
	ctx := t.Context()
	cfg := openbao.Load(config.New())
	if cfg == nil {
		t.Fatal("BASTION_OPENBAO_ADDR is not set")
	}
	c, err := openbao.NewClient(cfg, "controlplane", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	k := New(c)
	path := inventory.SecretPath(uuid.New(), uuid.New())

	v1, err := k.Write(ctx, path, map[string]any{"password": "first"})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := k.Write(ctx, path, map[string]any{"password": "second"})
	if err != nil {
		t.Fatal(err)
	}
	if v1 != 1 || v2 != 2 {
		t.Fatalf("versions %d %d", v1, v2)
	}
	if err := k.DestroyBefore(ctx, path, v2); err != nil {
		t.Fatal(err)
	}
	versions, err := c.KV().GetVersionsAsList(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if v.Destroyed != (v.Version == 1) {
			t.Errorf("version %d destroyed=%v", v.Version, v.Destroyed)
		}
	}
	// A pending version destroyed alone (ADR-0070): the one before stays.
	v3, err := k.Write(ctx, path, map[string]any{"password": "pending"})
	if err != nil {
		t.Fatal(err)
	}
	if err := k.DestroyVersions(ctx, path, []int{v3}); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Read(ctx, path, v2); err != nil || got["password"] != "second" {
		t.Fatalf("version 2 after destroying 3: %v %v", got, err)
	}
	if got, err := k.Read(ctx, path, v3); err == nil && got["password"] != nil {
		t.Fatal("destroyed version still readable")
	}
	if err := k.DestroyAll(ctx, path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.KV().Get(ctx, path); err == nil {
		t.Error("secret still readable after DestroyAll")
	}
	if err := k.DestroyAll(ctx, path); err != nil {
		t.Errorf("DestroyAll of a missing path: %v", err)
	}
}

var _ interface {
	inventory.Vault
	inventory.SecretWrapper
} = (*KV)(nil)

// TestOpenBaoWrappedDelivery: the control plane wraps a secret version, the
// ssh-gateway identity (shipped policy: lookup and unwrap only) unwraps it
// once (EP-SEC-03). The script passes the gateway's AppRole files in
// BASTION_TEST_GATEWAY_ROLE_ID_FILE and BASTION_TEST_GATEWAY_SECRET_ID_FILE.
func TestOpenBaoWrappedDelivery(t *testing.T) {
	if os.Getenv("BASTION_TEST_OPENBAO") != "1" {
		t.Skip("set BASTION_TEST_OPENBAO=1 with a reachable OpenBao (scripts/openbao-integration.sh)")
	}
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := openbao.Load(config.New())
	if cfg == nil {
		t.Fatal("BASTION_OPENBAO_ADDR is not set")
	}
	cp, err := openbao.NewClient(cfg, "controlplane", log)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Login(ctx); err != nil {
		t.Fatal(err)
	}
	gwCfg := *cfg
	gwCfg.AuthRole = "bastionos-ssh-gateway"
	gwCfg.RoleIDFile = os.Getenv("BASTION_TEST_GATEWAY_ROLE_ID_FILE")
	gwCfg.SecretIDFile = os.Getenv("BASTION_TEST_GATEWAY_SECRET_ID_FILE")
	gw, err := openbao.NewClient(&gwCfg, "ssh-gateway", log)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Login(ctx); err != nil {
		t.Fatal(err)
	}

	k := New(cp)
	path := inventory.SecretPath(uuid.New(), uuid.New())
	if _, err := k.Write(ctx, path, map[string]any{"password": "first"}); err != nil {
		t.Fatal(err)
	}
	v2, err := k.Write(ctx, path, map[string]any{"private_key": "key", "passphrase": "pp"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.DestroyAll(context.Background(), path) })

	w, err := k.Wrap(ctx, path, v2)
	if err != nil {
		t.Fatal(err)
	}
	if w.Token == "" || time.Until(w.Expires) > openbao.MaxWrapTTL || time.Until(w.Expires) < 30*time.Second {
		t.Fatalf("wrapped: %v", w)
	}
	// The control plane's policy cannot unwrap: only gateways deliver.
	if _, err := cp.UnwrapKV(ctx, w); err == nil {
		t.Fatal("control plane unwrapped a credential")
	}
	// Presented as another account's secret: refused, token not spent.
	other := w
	other.Path = inventory.SecretPath(uuid.New(), uuid.New())
	if _, err := gw.UnwrapKV(ctx, other); !errors.Is(err, openbao.ErrWrapMismatch) {
		t.Fatalf("other path: %v", err)
	}
	got, err := gw.UnwrapKV(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if got["private_key"] != "key" || got["passphrase"] != "pp" || len(got) != 2 {
		t.Fatalf("unwrapped %d fields", len(got))
	}
	if _, err := gw.UnwrapKV(ctx, w); !errors.Is(err, openbao.ErrWrapInvalid) {
		t.Fatalf("second unwrap: %v", err)
	}

	// An older version is wrapped as asked, and checked as such.
	w1, err := k.Wrap(ctx, path, 1)
	if err != nil {
		t.Fatal(err)
	}
	stale := w1
	stale.Version = v2
	if _, err := gw.UnwrapKV(ctx, stale); !errors.Is(err, openbao.ErrWrapMismatch) {
		t.Fatalf("version mismatch: %v", err)
	}
	// A destroyed version cannot be delivered.
	if err := k.DestroyBefore(ctx, path, v2); err != nil {
		t.Fatal(err)
	}
	if w, err := k.Wrap(ctx, path, 1); err == nil {
		if _, err := gw.UnwrapKV(ctx, w); err == nil {
			t.Fatal("destroyed version delivered")
		}
	}
}

// TestOpenBaoRecordingKeys: the control plane creates the derived
// recording key; the ssh-gateway identity gets data keys but cannot decrypt
// them; the control plane decrypts a key only with the organization it was
// made for (ADR-0023).
func TestOpenBaoRecordingKeys(t *testing.T) {
	if os.Getenv("BASTION_TEST_OPENBAO") != "1" {
		t.Skip("set BASTION_TEST_OPENBAO=1 with a reachable OpenBao (scripts/openbao-integration.sh)")
	}
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := openbao.Load(config.New())
	if cfg == nil {
		t.Fatal("BASTION_OPENBAO_ADDR is not set")
	}
	cp, err := openbao.NewClient(cfg, "controlplane", log)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Login(ctx); err != nil {
		t.Fatal(err)
	}
	gwCfg := *cfg
	gwCfg.AuthRole = "bastionos-ssh-gateway"
	gwCfg.RoleIDFile = os.Getenv("BASTION_TEST_GATEWAY_ROLE_ID_FILE")
	gwCfg.SecretIDFile = os.Getenv("BASTION_TEST_GATEWAY_SECRET_ID_FILE")
	gw, err := openbao.NewClient(&gwCfg, "ssh-gateway", log)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Login(ctx); err != nil {
		t.Fatal(err)
	}

	keys := NewRecordingKeys(cp)
	if err := keys.EnsureKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := NewRecordingKeys(cp).EnsureKey(ctx); err != nil {
		t.Fatalf("existing key: %v", err)
	}
	org, other := uuid.NewString(), uuid.NewString()
	dk, err := gw.RecordingDataKey(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	dk2, err := gw.RecordingDataKey(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if len(dk.Plaintext) != 32 || string(dk.Plaintext) == string(dk2.Plaintext) {
		t.Fatal("data keys are not fresh 256-bit keys")
	}
	got, err := keys.DecryptKey(ctx, org, dk.Ciphertext)
	if err != nil || string(got) != string(dk.Plaintext) {
		t.Fatalf("decrypt: %v", err)
	}
	if _, err := keys.DecryptKey(ctx, other, dk.Ciphertext); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("another organization's context: %v", err)
	}
	// The gateway's policy cannot decrypt recordings.
	if _, err := NewRecordingKeys(gw).DecryptKey(ctx, org, dk.Ciphertext); err == nil || errors.Is(err, ErrUndecryptable) {
		t.Fatalf("gateway decrypt: %v", err)
	}
}

// TestOpenBaoCheckpointSigner: the shipped policy lets the control plane
// sign audit checkpoints with the Ed25519 Transit key, and read its public
// keys, which verify the signature offline (ADR-0054).
func TestOpenBaoCheckpointSigner(t *testing.T) {
	if os.Getenv("BASTION_TEST_OPENBAO") != "1" {
		t.Skip("set BASTION_TEST_OPENBAO=1 with a reachable OpenBao (scripts/openbao-integration.sh)")
	}
	ctx := t.Context()
	cfg := openbao.Load(config.New())
	if cfg == nil {
		t.Fatal("BASTION_OPENBAO_ADDR is not set")
	}
	c, err := openbao.NewClient(cfg, "controlplane", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	s := NewCheckpointSigner(c)
	msg := []byte("bastionos.audit.checkpoint/v1\ntest\n")
	sig, version, err := s.Sign(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.PublicKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(keys[version], msg, sig) {
		t.Fatalf("signature of version %d does not verify with %v", version, keys)
	}
	// Anchors in KV, outside the database.
	anchors := NewCheckpointAnchors(c)
	org := uuid.New()
	if _, _, ok, err := anchors.Get(ctx, org); ok || err != nil {
		t.Fatalf("anchor before any: %v %v", ok, err)
	}
	hash := make([]byte, 32)
	hash[0] = 9
	if err := anchors.Put(ctx, org, 42, hash); err != nil {
		t.Fatal(err)
	}
	if seq, h, ok, err := anchors.Get(ctx, org); !ok || err != nil || seq != 42 || h[0] != 9 {
		t.Fatalf("anchor: %d %v %v %v", seq, h, ok, err)
	}
	// The first event retention kept (ADR-0063): it never decreases.
	if first, err := anchors.Retained(ctx, org); first != 0 || err != nil {
		t.Fatalf("retention mark before any: %d %v", first, err)
	}
	for _, first := range []int64{30, 12} {
		if err := anchors.Retain(ctx, org, first); err != nil {
			t.Fatal(err)
		}
	}
	if first, err := anchors.Retained(ctx, org); first != 30 || err != nil {
		t.Fatalf("retention mark: %d %v", first, err)
	}
	if seq, _, _, _ := anchors.Get(ctx, org); seq != 42 {
		t.Fatalf("the anchor changed with the mark: %d", seq)
	}
}
