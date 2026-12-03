// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package redis

import (
	"context"
	"log/slog"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore/certtest"
)

// TestCertificateAccountAgainstValkey signs in to a real Valkey that wants
// a client certificate and a password (tls-auth-clients yes, ADR-0090):
// the gateway presents the certificate issued for the account and signs
// in as its ACL user.
func TestCertificateAccountAgainstValkey(t *testing.T) {
	targets := certtest.Load(t)
	addr := os.Getenv("BASTION_TEST_CERT_REDIS_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_CERT_REDIS_ADDR not set")
	}
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{ended: map[string]string{}, policies: map[string]string{}, grant: dbcore.Grant{
		OrgID: certtest.Org, AssetID: certtest.Asset, AssetName: "redis", Address: host, Port: p, Username: "bastion_cert", CredentialType: dbcore.CredentialCertificate,
		ClientCertificate: &openbao.WrappedCertificate{Token: "s.cert", Mount: "bastionos-pki", Issuer: openbao.AssetIssuer(certtest.Asset), Role: "db-client", CommonName: "bastion_cert", Organization: certtest.Org},
		Credential:        openbao.WrappedSecret{Token: "s.password", Path: "p", Version: 1},
		ExpiresAt:         time.Now().Add(time.Hour),
	}}
	vault := &certtest.Unwrapper{T: targets, Password: os.Getenv("BASTION_TEST_CERT_REDIS_PASSWORD")}
	srv := &Server{CP: cp, Vault: vault, TLS: selfSigned(t), Log: slog.New(slog.DiscardHandler), HeartbeatInterval: 50 * time.Millisecond,
		Upstream: dbcore.Upstream{Mode: dbcore.UpstreamVerifyFull, Roots: targets.Roots}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, ln)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	h := &harness{cp: cp, addr: ln.Addr().String()}

	c := h.signedIn(t)
	if got := c.do("ACL", "WHOAMI"); got != "$12\r\nbastion_cert\r\n" {
		t.Fatalf("acl whoami: %q", got)
	}
	if vault.Issued != 1 {
		t.Fatalf("%d certificates", vault.Issued)
	}

	// Without a password, a Redis certificate account cannot sign in.
	vault.Password = ""
	cp.mu.Lock()
	cp.grant.Credential = openbao.WrappedSecret{}
	cp.mu.Unlock()
	c = h.dial(t)
	if got := c.do("AUTH", "bob#cache@redis", "bdt_good"); got == "+OK\r\n" {
		t.Fatal("signed in without a password")
	}
}
