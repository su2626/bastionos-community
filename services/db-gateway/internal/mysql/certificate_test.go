// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"context"
	"crypto/x509/pkix"
	"database/sql"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore/certtest"
)

// TestCertificateAccountAgainstMySQL signs in to a real MySQL 8.4 whose
// user has no password and REQUIRE SUBJECT (ADR-0090): the gateway
// presents the certificate issued for the account.
func TestCertificateAccountAgainstMySQL(t *testing.T) {
	targets := certtest.Load(t)
	if targets.MySQL == "" {
		t.Skip("BASTION_TEST_CERT_MYSQL_ADDR not set")
	}
	ctx := t.Context()
	host, portText, _ := net.SplitHostPort(targets.MySQL)
	port, _ := strconv.Atoi(portText)
	cp := &fakeCP{ended: map[string]string{}, refuse: map[string]string{},
		grant: dbcore.Grant{OrgID: certtest.Org, AssetID: certtest.Asset, AssetName: "db", Address: host, Port: port, Username: "bastion_cert", CredentialType: dbcore.CredentialCertificate,
			ClientCertificate: &openbao.WrappedCertificate{Token: "s.cert", Mount: "bastionos-pki", Issuer: openbao.AssetIssuer(certtest.Asset), Role: "db-client", CommonName: "bastion_cert", Organization: certtest.Org},
			Actions:           []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour)}}
	vault := &certtest.Unwrapper{T: targets}
	logs := &syncBuffer{}
	srv := &Server{CP: cp, Vault: vault, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(logs, nil)),
		HeartbeatInterval: 100 * time.Millisecond, Upstream: dbcore.Upstream{Mode: dbcore.UpstreamVerifyFull, Roots: targets.Roots}}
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
	open := func() *sql.DB {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.TLSConfig = "bob#app@db", "bdt_good", "tcp", ln.Addr().String(), "skip-verify"
		c, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		d := sql.OpenDB(c)
		t.Cleanup(func() { _ = d.Close() })
		return d
	}

	var who, cipher string
	if err := open().QueryRowContext(ctx, "SELECT CURRENT_USER(), (SELECT VARIABLE_VALUE FROM performance_schema.session_status WHERE VARIABLE_NAME = 'Ssl_cipher')").
		Scan(&who, &cipher); err != nil || who != "bastion_cert@%" || cipher == "" {
		t.Fatalf("current_user %q cipher %q: %v", who, cipher, err)
	}

	// Another subject: the server refuses it.
	vault.Subject = &pkix.Name{Organization: []string{"Other"}, CommonName: "bastion_cert", SerialNumber: certtest.Org}
	if err := open().PingContext(ctx); err == nil {
		t.Fatal("signed in with another subject")
	}
	vault.Subject = nil
	// PT-07: another organization's account on the same server, with its
	// own certificate: REQUIRE SUBJECT names the organization.
	cp.mu.Lock()
	cp.grant.OrgID, cp.grant.ClientCertificate.Organization = certtest.OtherOrg, certtest.OtherOrg
	cp.mu.Unlock()
	if err := open().PingContext(ctx); err == nil {
		t.Fatal("signed in with another organization's certificate")
	}
	cp.mu.Lock()
	cp.grant.OrgID, cp.grant.ClientCertificate.Organization = certtest.Org, certtest.Org
	cp.mu.Unlock()
	// Without verifying the server, the certificate is never presented.
	srv.Upstream = dbcore.Upstream{Mode: dbcore.UpstreamRequire}
	if err := open().PingContext(ctx); err == nil {
		t.Fatal("signed in with an unverified server")
	}
	waitLog(t, logs, "a certificate account needs a verified server")
}

func waitLog(t *testing.T, logs *syncBuffer, want string) {
	t.Helper()
	for range 100 {
		if strings.Contains(logs.String(), want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not logged: %q", want)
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
