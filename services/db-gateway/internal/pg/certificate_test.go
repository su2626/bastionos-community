// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"context"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore/certtest"
)

// TestCertificateAccountAgainstPostgreSQL signs in to a real server that
// knows the user by client certificate only (`cert` in pg_hba.conf,
// ADR-0090): the gateway presents the certificate issued for the
// account, and nothing else gets in.
func TestCertificateAccountAgainstPostgreSQL(t *testing.T) {
	targets := certtest.Load(t)
	if targets.PostgreSQL == "" {
		t.Skip("BASTION_TEST_CERT_PG_ADDR not set")
	}
	ctx := t.Context()
	host, port, _ := net.SplitHostPort(targets.PostgreSQL)
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{ended: map[string]string{}, refuse: map[string]string{},
		grant: Grant{OrgID: certtest.Org, AssetID: certtest.Asset, AssetName: "pg", Address: host, Port: p, Username: "bastion_cert", CredentialType: dbcore.CredentialCertificate,
			ClientCertificate: &openbao.WrappedCertificate{Token: "s.cert", Mount: "bastionos-pki", Issuer: openbao.AssetIssuer(certtest.Asset), Role: "db-client", CommonName: "bastion_cert", Organization: certtest.Org},
			Actions:           []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour)}}
	vault := &certtest.Unwrapper{T: targets}
	logs := &syncBuffer{}
	srv := &Server{CP: cp, Vault: vault, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(logs, nil)),
		HeartbeatInterval: 100 * time.Millisecond, Upstream: Upstream{Mode: UpstreamVerifyFull, Roots: targets.Roots}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(sctx, ln) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d dbname=postgres user='bob#app@pg' password='bdt_good' sslmode=require", ln.Addr().(*net.TCPAddr).Port)

	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var who string
	var ssl bool
	if err := c.QueryRow(ctx, "SELECT current_user, ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&who, &ssl); err != nil || who != "bastion_cert" || !ssl {
		t.Fatalf("current_user %q ssl %v: %v", who, ssl, err)
	}
	// client_dn is cut at 63 bytes.
	var cn string
	if err := c.QueryRow(ctx, "SELECT client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&cn); err != nil || !strings.HasPrefix(cn, "/O=BastionOS/CN=bastion_cert/serialNumber=01a20055") {
		t.Fatalf("client_dn %q: %v", cn, err)
	}
	_ = c.Close(ctx)
	if vault.Issued != 1 {
		t.Fatalf("%d certificates", vault.Issued)
	}

	// A certificate for another user does not get in: the server checks
	// the common name, and so does the gateway before it dials.
	vault.Subject = &pkix.Name{CommonName: "postgres"}
	refusedWith(t, ctx, dsn, logs, "the client certificate is not for the account")
	// Nor one that names another organization than the grant's.
	vault.Subject = &pkix.Name{Organization: []string{"BastionOS"}, CommonName: "bastion_cert", SerialNumber: certtest.OtherOrg}
	refusedWith(t, ctx, dsn, logs, "the client certificate is not for the account's organization")
	vault.Subject = nil
	// PT-07: another organization's account on the same server, with its
	// own certificate, is refused by the server (clientname=DN and the
	// map in pg_ident.conf).
	cp.mu.Lock()
	cp.grant.OrgID, cp.grant.ClientCertificate.Organization = certtest.OtherOrg, certtest.OtherOrg
	cp.mu.Unlock()
	refusedWith(t, ctx, dsn, logs, "certificate authentication failed")
	cp.mu.Lock()
	cp.grant.OrgID, cp.grant.ClientCertificate.Organization = certtest.Org, certtest.Org
	cp.mu.Unlock()

	// Without verifying the server, the certificate is never presented.
	srv.Upstream = Upstream{Mode: UpstreamRequire}
	refusedWith(t, ctx, dsn, logs, "a certificate account needs a verified server")
	// A server that wants a password, while the account has none: refused
	// by the gateway, with no empty password sent.
	srv.Upstream = Upstream{Mode: UpstreamVerifyFull, Roots: targets.Roots}
	cp.mu.Lock()
	cp.grant.Username = "postgres"
	cp.grant.ClientCertificate.CommonName = "postgres"
	cp.mu.Unlock()
	refusedWith(t, ctx, dsn, logs, "the account signs in with its certificate only")
}

// refusedWith checks that a client is refused, and that the gateway logged why.
func refusedWith(t *testing.T, ctx context.Context, dsn string, logs *syncBuffer, why string) {
	t.Helper()
	if c, err := pgx.Connect(ctx, dsn); err == nil {
		_ = c.Close(ctx)
		t.Fatalf("signed in; want refused: %s", why)
	}
	waitFor(t, func() bool { return strings.Contains(logs.String(), why) })
}

// syncBuffer is a log that tests read while the server writes it.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
