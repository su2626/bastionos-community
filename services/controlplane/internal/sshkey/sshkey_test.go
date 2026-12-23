// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func line(t *testing.T, pub any) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestParse(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	small := &rsa.PublicKey{N: new(big.Int).Rsh(rsa2048.N, 1024), E: rsa2048.E}
	ed := line(t, edPub)
	private, err := ssh.MarshalPrivateKey(edPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(edPriv)
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		in      string
		err     error
		comment string
	}{
		"ed25519":              {in: ed},
		"with a comment":       {in: "  " + ed + " alice@laptop\n", comment: "alice@laptop"},
		"ecdsa":                {in: line(t, &ec.PublicKey)},
		"rsa 2048":             {in: line(t, &rsa2048.PublicKey)},
		"rsa too short":        {in: line(t, small), err: ErrUnsupported},
		"certificate":          {in: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))), err: ErrUnsupported},
		"options":              {in: `command="id" ` + ed, err: ErrInvalidKey},
		"two keys":             {in: ed + "\n" + ed, err: ErrInvalidKey},
		"empty":                {in: " ", err: ErrInvalidKey},
		"garbage":              {in: "ssh-ed25519 AAAA", err: ErrInvalidKey},
		"private key":          {in: string(pem.EncodeToMemory(private)), err: ErrPrivateKey},
		"private key of PuTTY": {in: "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none", err: ErrPrivateKey},
	} {
		t.Run(name, func(t *testing.T) {
			_, comment, err := Parse(c.in)
			if !errors.Is(err, c.err) || comment != c.comment {
				t.Fatalf("got %q, %v; want %q, %v", comment, err, c.comment, c.err)
			}
		})
	}
}

func TestName(t *testing.T) {
	for _, c := range []struct{ given, comment, want string }{
		{"laptop", "x", "laptop"}, {" ", "alice@laptop", "alice@laptop"}, {"", strings.Repeat("a", 80), strings.Repeat("a", 64)},
		{"", "", ""}, {strings.Repeat("a", 65), "", ""}, {"a\x1b[31m", "", ""}, {"a\u202eb", "", ""},
	} {
		if got, err := name(c.given, c.comment); got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("name(%q, %q) = %q, %v", c.given, c.comment, got, err)
		}
	}
}
