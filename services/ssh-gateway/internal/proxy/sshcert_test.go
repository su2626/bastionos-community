// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// certVault unwraps each SSH certificate token once, as OpenBao would,
// into a key certified by ca for the principal the token names.
type certVault struct {
	fakeVault
	ca   ssh.Signer
	seen []string
}

func (v *certVault) UnwrapSSHCertificate(_ context.Context, w openbao.WrappedSSHCertificate) (ssh.Signer, *ssh.Certificate, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.used[w.Token] {
		return nil, nil, openbao.ErrWrapInvalid
	}
	v.used[w.Token] = true
	v.seen = append(v.seen, w.Principal)
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sp, _ := ssh.NewPublicKey(pub)
	c := &ssh.Certificate{Key: sp, CertType: ssh.UserCert, KeyId: w.KeyID, ValidPrincipals: []string{w.Principal},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(5 * time.Minute).Unix())}
	if err := c.SignCert(rand.Reader, v.ca); err != nil {
		return nil, nil, err
	}
	ks, _ := ssh.NewSignerFromKey(k)
	s, err := ssh.NewCertSigner(c, ks)
	return s, c, err
}

// certTarget is an SSH server that trusts the user certificates of ca and
// nothing else (TrustedUserCAKeys); it records the key IDs it accepted.
type certTarget struct {
	addr      string
	mu        sync.Mutex
	ids       []string
	passwords int // passwords the server was sent
}

// certTargetPassword is how a certTarget treats the password root-pw.
type certTargetPassword int

const (
	noPassword       certTargetPassword = iota
	passwordAlone                       // also accepted on its own
	passwordAfterKey                    // asked after the certificate (AuthenticationMethods publickey,password)
)

func newCertTarget(t *testing.T, ca ssh.PublicKey) *certTarget {
	t.Helper()
	return newCertTargetWith(t, ca, noPassword)
}

func newCertTargetWith(t *testing.T, ca ssh.PublicKey, pw certTargetPassword) *certTarget {
	t.Helper()
	ct := &certTarget{}
	checkPassword := func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		ct.mu.Lock()
		ct.passwords++
		ct.mu.Unlock()
		if string(p) != "root-pw" {
			return nil, errors.New("wrong password")
		}
		return nil, nil
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.Marshal()) }}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		p, err := checker.Authenticate(m, k)
		if err == nil {
			ct.mu.Lock()
			ct.ids = append(ct.ids, k.(*ssh.Certificate).KeyId)
			ct.mu.Unlock()
			if pw == passwordAfterKey {
				return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{PasswordCallback: checkPassword}}
			}
		}
		return p, err
	}}
	if pw == passwordAlone {
		cfg.PasswordCallback = checkPassword
	}
	cfg.AddHostKey(signer(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					_ = nc.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "test")
				}
				_ = sc.Close()
			}()
		}
	}()
	ct.addr = ln.Addr().String()
	return ct
}

func (ct *certTarget) accepted() []string {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return append([]string(nil), ct.ids...)
}

func certGrant(t *testing.T, addr string) Grant {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	return Grant{ID: "c1", OrgID: "o1", AccountID: "a1", AssetName: "web-01", Address: host, Port: p, Username: "root",
		CredentialType: credentialCertificate,
		SSHCertificate: &openbao.WrappedSSHCertificate{Token: "s.cert", Mount: "bastionos-ssh", Role: "org-o1", Principal: "root", KeyID: "bastionos:alice:c1"},
		Actions:        []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour)}
}

func newCA(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A certificate account signs in with the certificate issued for its
// connection, which a server trusting the organization's authority
// accepts; the key ID the server logs names the connection.
func TestCertificateAccountSignsIn(t *testing.T) {
	ca := newCA(t)
	target := newCertTarget(t, ca.PublicKey())
	v := &certVault{fakeVault: fakeVault{used: map[string]bool{}}, ca: ca}
	s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, Vault: v, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second, Dial: (&net.Dialer{}).DialContext}
	g := certGrant(t, target.addr)
	c, err := s.connect(context.Background(), g)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	_ = c.Close()
	if ids := target.accepted(); len(ids) != 1 || ids[0] != "bastionos:alice:c1" {
		t.Fatalf("the server accepted %v", ids)
	}
	// The token is single-use: the same grant does not sign in again.
	if _, err := s.connect(context.Background(), g); !errors.Is(err, openbao.ErrWrapInvalid) {
		t.Fatalf("second use: %v", err)
	}
}

func TestCertificateAccountRefusals(t *testing.T) {
	ca := newCA(t)
	target := newCertTarget(t, ca.PublicKey())
	for name, tc := range map[string]struct {
		change func(*Grant)
		vault  func() Unwrapper
	}{
		// A certificate for another user than the account's is never
		// unwrapped.
		"another principal": {change: func(g *Grant) { g.SSHCertificate.Principal = "admin" }},
		// A control plane that issued none.
		"no certificate": {change: func(g *Grant) { g.SSHCertificate = nil }},
		// Another authority than the one the server trusts.
		"another authority": {vault: func() Unwrapper { return &certVault{fakeVault: fakeVault{used: map[string]bool{}}, ca: newCA(t)} }},
		// A vault that cannot unwrap certificates.
		"old vault": {vault: func() Unwrapper { return &fakeVault{used: map[string]bool{}} }},
	} {
		t.Run(name, func(t *testing.T) {
			var v Unwrapper = &certVault{fakeVault: fakeVault{used: map[string]bool{}}, ca: ca}
			if tc.vault != nil {
				v = tc.vault()
			}
			s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, Vault: v, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second, Dial: (&net.Dialer{}).DialContext}
			g := certGrant(t, target.addr)
			if tc.change != nil {
				tc.change(&g)
			}
			if c, err := s.connect(context.Background(), g); err == nil {
				_ = c.Close()
				t.Fatal("signed in")
			}
			if cv, ok := v.(*certVault); ok && name != "another authority" && len(cv.seen) != 0 {
				t.Fatalf("unwrapped for %v", cv.seen)
			}
		})
	}
}

// An optional password of a certificate account is offered after the
// certificate, for a server that asks for both.
// The password of a certificate account comes after the certificate: a
// server asking for both gets both, a server that does not trust the
// authority never gets the password, even if it would accept it alone.
func TestCertificateAccountWithPassword(t *testing.T) {
	ca := newCA(t)
	for _, tc := range []struct {
		name   string
		ca     ssh.PublicKey
		mode   certTargetPassword
		signIn bool
	}{
		{"asked after the certificate", ca.PublicKey(), passwordAfterKey, true},
		{"authority not trusted", newCA(t).PublicKey(), passwordAlone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newCertTargetWith(t, tc.ca, tc.mode)
			v := &certVault{fakeVault: fakeVault{used: map[string]bool{}}, ca: ca}
			s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, Vault: v, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				DialTimeout: 5 * time.Second, Dial: (&net.Dialer{}).DialContext}
			g := certGrant(t, target.addr)
			g.Credential = openbao.WrappedSecret{Token: "s.pw", Path: "orgs/o1/accounts/a1", Version: 1}
			c, err := s.connect(context.Background(), g)
			target.mu.Lock()
			passwords := target.passwords
			target.mu.Unlock()
			if !tc.signIn {
				if err == nil {
					_ = c.Close()
					t.Fatal("signed in with the password alone")
				}
				if passwords != 0 {
					t.Fatalf("the server was sent %d passwords", passwords)
				}
				return
			}
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			_ = c.Close()
			if passwords != 1 || len(target.accepted()) != 1 {
				t.Fatalf("passwords %d, certificates %v", passwords, target.accepted())
			}
		})
	}
}
