// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// TestOpenBaoDatabaseAuthorities runs against a real OpenBao with the
// shipped policies (scripts/openbao-integration.sh): each database has
// its own authority (ADR-0091), its certificates verify against it and
// not against another database's, and it goes with the database.
func TestOpenBaoDatabaseAuthorities(t *testing.T) {
	if os.Getenv("BASTION_TEST_OPENBAO") != "1" || os.Getenv("BASTION_OPENBAO_PKI_MOUNT") == "" {
		t.Skip("set BASTION_TEST_OPENBAO=1 and BASTION_OPENBAO_PKI_MOUNT with a reachable OpenBao (scripts/openbao-integration.sh)")
	}
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := openbao.Load(config.New())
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

	org := uuid.NewString()
	a, b := openbao.AssetIssuer(uuid.NewString()), openbao.AssetIssuer(uuid.NewString())
	t.Cleanup(func() {
		_ = cp.DeleteIssuer(context.Background(), a)
		_ = cp.DeleteIssuer(context.Background(), b)
	})
	if _, err := cp.Issuer(ctx, a); !errors.Is(err, openbao.ErrNoIssuer) {
		t.Fatalf("before set-up: %v", err)
	}
	if _, err := cp.WrapCertificate(ctx, a, "app", org, openbao.MaxWrapTTL); !errors.Is(err, openbao.ErrNoIssuer) {
		t.Fatalf("issued without an authority: %v", err)
	}
	authA, created, err := cp.EnsureIssuer(ctx, a, "pg-prod")
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	again, created, err := cp.EnsureIssuer(ctx, a, "pg-prod")
	if err != nil || created || again.SHA256 != authA.SHA256 {
		t.Fatalf("again: %v %v", created, err)
	}
	authB, _, err := cp.EnsureIssuer(ctx, b, "pg-test")
	if err != nil || authB.SHA256 == authA.SHA256 {
		t.Fatalf("another database: %v", err)
	}

	w, err := cp.WrapCertificate(ctx, a, "app", org, openbao.MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	// The gateway refuses it as another database's.
	other := w
	other.Issuer = b
	if _, err := gw.UnwrapCertificate(ctx, other); !errors.Is(err, openbao.ErrWrapMismatch) {
		t.Fatalf("as another database's: %v", err)
	}
	w, err = cp.WrapCertificate(ctx, a, "app", org, openbao.MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := gw.UnwrapCertificate(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(auth openbao.Authority) error {
		blk, _ := pem.Decode([]byte(auth.Certificate))
		ca, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		_, err = cc.TLS.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	if err := verify(authA); err != nil {
		t.Fatalf("against its database's authority: %v", err)
	}
	if err := verify(authB); err == nil {
		t.Fatal("verified against another database's authority")
	}

	// Gone with the database.
	if err := cp.DeleteIssuer(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := cp.DeleteIssuer(ctx, a); err != nil {
		t.Fatalf("twice: %v", err)
	}
	if _, err := cp.WrapCertificate(ctx, a, "app", org, openbao.MaxWrapTTL); !errors.Is(err, openbao.ErrNoIssuer) {
		t.Fatalf("issued after removal: %v", err)
	}
	if _, err := cp.Issuer(ctx, b); err != nil {
		t.Fatalf("the other database's: %v", err)
	}
}
