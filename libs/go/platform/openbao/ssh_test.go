// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
	"golang.org/x/crypto/ssh"
)

// testSSHCA signs user certificates as the organization's role would.
type testSSHCA struct{ signer ssh.Signer }

func newTestSSHCA(t *testing.T) testSSHCA {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return testSSHCA{s}
}

// issue returns the private key (OpenSSH PEM) and the certificate
// (authorized_keys form) for principal; change edits the certificate
// before it is signed.
func (ca testSSHCA) issue(t *testing.T, principal, keyID string, change func(*ssh.Certificate)) (string, string) {
	t.Helper()
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := &ssh.Certificate{Key: sp, Serial: 42, CertType: ssh.UserCert, KeyId: keyID, ValidPrincipals: []string{principal},
		ValidAfter: uint64(now.Add(-30 * time.Second).Unix()), ValidBefore: uint64(now.Add(SSHCertificateTTL).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": "", "permit-port-forwarding": ""}}}
	if change != nil {
		change(c)
	}
	if err := c.SignCert(rand.Reader, ca.signer); err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk)), string(ssh.MarshalAuthorizedKey(c))
}

func TestSSHCertificateChecks(t *testing.T) {
	ca := newTestSSHCA(t)
	const user, id = "root", "bastionos:alice:0193"
	key, cert := ca.issue(t, user, id, nil)
	signer, c, err := checkSSHCertificate(key, cert, user, id, time.Now())
	if err != nil {
		t.Fatalf("a good certificate was refused: %v", err)
	}
	if _, ok := signer.PublicKey().(*ssh.Certificate); !ok || c.KeyId != id {
		t.Fatal("the signer does not present the certificate")
	}
	other := newTestSSHCA(t)
	otherKey, _ := other.issue(t, user, id, nil)
	for name, tc := range map[string]struct {
		change func(*ssh.Certificate)
		key    string
	}{
		"another principal": {change: func(c *ssh.Certificate) { c.ValidPrincipals = []string{"admin"} }},
		"two principals":    {change: func(c *ssh.Certificate) { c.ValidPrincipals = []string{"root", "admin"} }},
		"host certificate":  {change: func(c *ssh.Certificate) { c.CertType = ssh.HostCert }},
		"another key ID":    {change: func(c *ssh.Certificate) { c.KeyId = "someone" }},
		"critical option":   {change: func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "/bin/true"} }},
		"agent forwarding":  {change: func(c *ssh.Certificate) { c.Extensions["permit-agent-forwarding"] = "" }},
		"expired":           {change: func(c *ssh.Certificate) { c.ValidBefore = uint64(time.Now().Add(-time.Second).Unix()) }},
		"too long":          {change: func(c *ssh.Certificate) { c.ValidBefore = uint64(time.Now().Add(time.Hour).Unix()) }},
		"forever":           {change: func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity }},
		"not yet valid":     {change: func(c *ssh.Certificate) { c.ValidAfter = uint64(time.Now().Add(5 * time.Minute).Unix()) }},
		"for another key":   {key: otherKey},
	} {
		t.Run(name, func(t *testing.T) {
			k, crt := ca.issue(t, user, id, tc.change)
			if tc.key != "" {
				k = tc.key
			}
			if _, _, err := checkSSHCertificate(k, crt, user, id, time.Now()); !errors.Is(err, ErrWrapMismatch) {
				t.Fatalf("accepted or wrong error: %v", err)
			}
		})
	}
	t.Run("bad signature", func(t *testing.T) {
		k, crt := ca.issue(t, user, id, nil)
		pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(crt))
		c := pub.(*ssh.Certificate)
		c.Signature.Blob[0] ^= 1
		if _, _, err := checkSSHCertificate(k, string(ssh.MarshalAuthorizedKey(c)), user, id, time.Now()); err == nil {
			t.Fatal("a certificate with a bad signature was accepted")
		}
	})
}

func TestSSHKeyIDAndPrincipals(t *testing.T) {
	if got := SSHKeyID(`al ice"x:y`, "0193-ab"); got != "bastionos:al_ice_x_y:0193-ab" || !keyIDRE.MatchString(got) {
		t.Fatalf("key ID %q", got)
	}
	for _, ok := range []string{"root", "deploy", "svc.app", "DOMAIN\\admin", "user@realm", "web-1$"} {
		if !ValidSSHPrincipal(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "root,admin", "a b", "x\n", strings.Repeat("a", 65), "*"} {
		if ValidSSHPrincipal(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	w := WrappedSSHCertificate{Token: "s.secret", Mount: DefaultSSHMount, Role: SSHIssuer(testOrg), Principal: "root", KeyID: "k"}
	if strings.Contains(w.String(), "s.secret") || strings.Contains(w.GoString(), "s.secret") || strings.Contains(w.LogValue().String(), "s.secret") {
		t.Fatal("the wrapping token shows")
	}
}

func TestSSHRequirementsAreOptional(t *testing.T) {
	cfg := &Config{KVMount: "bastionos-kv", TransitMount: "bastionos-transit", SSHMount: DefaultSSHMount}
	reqs, err := Requirements("controlplane", cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range reqs {
		if strings.HasPrefix(r.Path, DefaultSSHMount+"/") {
			n++
			if !r.Optional {
				t.Errorf("%s is not optional", r.Path)
			}
		}
	}
	if n != 4 {
		t.Fatalf("%d SSH requirements", n)
	}
	gw, _ := Requirements("ssh-gateway", cfg)
	for _, r := range gw {
		if strings.HasPrefix(r.Path, DefaultSSHMount) {
			t.Fatalf("the gateway needs %s", r.Path)
		}
	}
}

// TestSSHCertificatesAgainstOpenBao runs against a real OpenBao when
// BASTION_TEST_OPENBAO_ADDR and BASTION_TEST_OPENBAO_TOKEN name one (a dev
// server: scripts/ssh-cert-lab.sh starts one). It mounts the SSH engine,
// sets up an organization's authority, issues a wrapped certificate,
// checks and unwraps it.
func TestSSHCertificatesAgainstOpenBao(t *testing.T) {
	addr, token := os.Getenv("BASTION_TEST_OPENBAO_ADDR"), os.Getenv("BASTION_TEST_OPENBAO_TOKEN")
	if addr == "" || token == "" {
		t.Skip("BASTION_TEST_OPENBAO_ADDR and BASTION_TEST_OPENBAO_TOKEN are not set")
	}
	ac := api.DefaultConfig()
	ac.Address = addr
	a, err := api.NewClient(ac)
	if err != nil {
		t.Fatal(err)
	}
	a.SetToken(token)
	mount := "test-ssh-" + strings.ToLower(rand.Text()[:8])
	if err := a.Sys().Mount(mount, &api.MountInput{Type: "ssh"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Sys().Unmount(mount) })
	c := &Client{cfg: &Config{SSHMount: mount}, api: a, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if _, err := c.SSHAuthorityOf(ctx, testOrg); !errors.Is(err, ErrNoSSHAuthority) {
		t.Fatalf("no authority yet: %v", err)
	}
	if _, err := c.WrapSSHCertificate(ctx, testOrg, "root", "bastionos:t:1", MaxWrapTTL); !errors.Is(err, ErrNoSSHAuthority) {
		t.Fatalf("issue without an authority: %v", err)
	}
	auth, created, err := c.EnsureSSHAuthority(ctx, testOrg)
	if err != nil || !created || !strings.HasPrefix(auth.PublicKey, "ssh-ed25519 ") || !strings.HasPrefix(auth.SHA256, "SHA256:") {
		t.Fatalf("set up: %+v %v %v", auth, created, err)
	}
	again, created, err := c.EnsureSSHAuthority(ctx, testOrg)
	if err != nil || created || again != auth {
		t.Fatalf("set up again: %+v %v %v", again, created, err)
	}
	other := "01a20055-d0e1-701a-9c17-00000000beef"
	otherAuth, _, err := c.EnsureSSHAuthority(ctx, other)
	if err != nil || otherAuth.SHA256 == auth.SHA256 {
		t.Fatalf("each organization has its own authority: %v", err)
	}
	w, err := c.WrapSSHCertificate(ctx, testOrg, "root", "bastionos:alice:0193", MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	// Another principal than the one issued for: refused, and spent.
	bad := w
	bad.Principal = "admin"
	if _, _, err := c.UnwrapSSHCertificate(ctx, bad); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("another principal: %v", err)
	}
	if _, _, err := c.UnwrapSSHCertificate(ctx, w); !errors.Is(err, ErrWrapInvalid) {
		t.Fatalf("a spent token: %v", err)
	}
	w, err = c.WrapSSHCertificate(ctx, testOrg, "root", "bastionos:alice:0194", MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	// The other organization's role: the wrapped path differs.
	wrong := w
	wrong.Role = SSHIssuer(other)
	if _, _, err := c.UnwrapSSHCertificate(ctx, wrong); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("another organization: %v", err)
	}
	w, err = c.WrapSSHCertificate(ctx, testOrg, "root", "bastionos:alice:0195", MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	signer, cert, err := c.UnwrapSSHCertificate(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	caKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(auth.PublicKey))
	if ssh.FingerprintSHA256(cert.SignatureKey) != ssh.FingerprintSHA256(caKey) || signer == nil {
		t.Fatal("not signed by the organization's authority")
	}
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == auth.SHA256 }}
	if _, err := checker.Authenticate(fakeConn("root"), cert); err != nil {
		t.Fatalf("a server trusting the authority refuses it: %v", err)
	}
	if _, err := checker.Authenticate(fakeConn("admin"), cert); err == nil {
		t.Fatal("the certificate signs in as another user")
	}
}

// fakeConn is the connection metadata a server checks a certificate with.
type fakeConn string

func (c fakeConn) User() string        { return string(c) }
func (fakeConn) SessionID() []byte     { return nil }
func (fakeConn) ClientVersion() []byte { return nil }
func (fakeConn) ServerVersion() []byte { return nil }
func (fakeConn) RemoteAddr() net.Addr  { return &net.TCPAddr{} }
func (fakeConn) LocalAddr() net.Addr   { return &net.TCPAddr{} }
