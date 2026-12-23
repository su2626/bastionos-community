// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// dialKey signs in as login with keys, then with codes when asked. It
// returns what was shown.
func (g *gateway) dialKey(login string, codes []string, keys ...ssh.Signer) (*ssh.Client, string, error) {
	var shown strings.Builder
	asked := 0
	c, err := ssh.Dial("tcp", g.addr, &ssh.ClientConfig{
		User: login,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(keys...),
			ssh.RetryableAuthMethod(ssh.KeyboardInteractive(func(_, instruction string, qs []string, _ []bool) ([]string, error) {
				shown.WriteString(instruction)
				out := make([]string, len(qs))
				for i, q := range qs {
					shown.WriteString(q)
					if asked < len(codes) {
						out[i] = codes[asked]
					}
					asked++
				}
				return out, nil
			}), 10)},
		BannerCallback:  func(m string) error { shown.WriteString(m); return nil },
		HostKeyCallback: ssh.FixedHostKey(g.key),
		Timeout:         5 * time.Second,
	})
	return c, shown.String(), err
}

func TestSignInWithAKey(t *testing.T) {
	key := signer(t)
	start := func(t *testing.T, state string) *gateway {
		g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
		g.cp.userKey, g.cp.keyState = key.PublicKey(), state
		return g
	}
	run := func(t *testing.T, c *ssh.Client) {
		t.Helper()
		if out, _ := mustSession(t, c).Output("id"); string(out) != "ran: id" {
			t.Fatalf("command: %q", out)
		}
		_ = c.Close()
	}
	t.Run("the key alone", func(t *testing.T) {
		g := start(t, "complete")
		c, shown, err := g.dialKey("alice#root@web-01", nil, key)
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
		if shown != "" || strings.Contains(g.cp.Calls(), "login:alice@") {
			t.Fatalf("asked %q: %s", shown, g.cp.Calls())
		}
	})
	t.Run("then the code", func(t *testing.T) {
		g := start(t, "verify")
		c, shown, err := g.dialKey("alice#root@web-01", []string{"123456"}, key)
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
		if strings.Contains(shown, "Password") || !strings.Contains(shown, "Authenticator code") {
			t.Fatalf("asked %q", shown)
		}
	})
	t.Run("a wrong code, then the right one", func(t *testing.T) {
		g := start(t, "verify")
		c, _, err := g.dialKey("alice#root@web-01", []string{"000000", "123456"}, key)
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
	})
	t.Run("three wrong codes", func(t *testing.T) {
		g := start(t, "verify")
		if _, _, err := g.dialKey("alice#root@web-01", []string{"0", "0", "0", "123456"}, key); err == nil {
			t.Fatal("a fourth code was taken")
		}
		if n := strings.Count(g.cp.Calls(), "mfa"); n != 3 {
			t.Fatalf("%d codes tried: %s", n, g.cp.Calls())
		}
		if strings.Contains(g.cp.Calls(), "authorize") {
			t.Fatalf("connection opened: %s", g.cp.Calls())
		}
	})
	t.Run("among other keys", func(t *testing.T) {
		g := start(t, "complete")
		c, _, err := g.dialKey("alice#root@web-01", nil, signer(t), signer(t), signer(t), signer(t), key)
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
	})
	t.Run("an unknown key falls back to the password", func(t *testing.T) {
		g := start(t, "complete")
		c, shown, err := g.dialKey("alice#root@web-01", []string{"alice-pw", "123456"}, signer(t))
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
		if !strings.Contains(shown, "Password") {
			t.Fatalf("asked %q", shown)
		}
	})
	t.Run("the key of someone else", func(t *testing.T) {
		g := start(t, "complete")
		if _, _, err := g.dialKey("bob#root@web-01", nil, key); err == nil {
			t.Fatal("bob signed in with alice's key")
		}
	})
	t.Run("a certificate", func(t *testing.T) {
		g := start(t, "complete")
		cert := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, key); err != nil {
			t.Fatal(err)
		}
		cs, err := ssh.NewCertSigner(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := g.dialKey("alice#root@web-01", nil, cs); err == nil {
			t.Fatal("certificate accepted")
		}
	})
	t.Run("a sign-in held for a review", func(t *testing.T) {
		g := start(t, "approval")
		g.cp.signInReview = reviewApproved
		c, shown, err := g.dialKey("alice#root@web-01", nil, key)
		if err != nil {
			t.Fatal(err)
		}
		run(t, c)
		if !strings.Contains(shown, msgApprovalWait) || !strings.Contains(shown, "confirmed by bob") {
			t.Fatalf("shown %q", shown)
		}
	})
	t.Run("no second factor set up", func(t *testing.T) {
		g := start(t, "enroll")
		if _, shown, err := g.dialKey("alice#root@web-01", nil, key); err == nil || !strings.Contains(shown, msgEnroll) {
			t.Fatalf("%v, shown %q", err, shown)
		}
	})
	t.Run("no single sign-on lately", func(t *testing.T) {
		g := start(t, "sso")
		if _, shown, err := g.dialKey("alice#root@web-01", nil, key); err == nil || !strings.Contains(shown, msgSSOFirst) {
			t.Fatalf("%v, shown %q", err, shown)
		}
	})
	t.Run("a denied target", func(t *testing.T) {
		g := start(t, "complete")
		if _, shown, err := g.dialKey("alice#root@db-01", nil, key); err == nil || !strings.Contains(shown, msgDenied) {
			t.Fatalf("%v, shown %q", err, shown)
		}
		waitCalls(t, g.cp, "logout:full")
	})
}
