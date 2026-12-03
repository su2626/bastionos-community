// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// TestRunPasswdLive changes a password on a real OpenSSH server named by
// BASTION_ROTATION_TARGET (address), BASTION_ROTATION_USER and
// BASTION_ROTATION_PASSWORD; skipped without them.
func TestRunPasswdLive(t *testing.T) {
	addr, user, pw := os.Getenv("BASTION_ROTATION_TARGET"), os.Getenv("BASTION_ROTATION_USER"), os.Getenv("BASTION_ROTATION_PASSWORD")
	if addr == "" {
		t.Skip("set BASTION_ROTATION_TARGET")
	}
	dial := func(p string) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: passwordAuth(p),
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) // #nosec G106 -- a test target
	}
	c, err := dial(pw)
	if err != nil {
		t.Fatal(err)
	}
	next := "Rot-" + time.Now().Format("150405.000") + "-xY9z!kq"
	res, reason := runPasswd(context.Background(), c, pw, next)
	_ = c.Close()
	if res != passwdChanged {
		t.Fatalf("passwd: %v %s", res, reason)
	}
	if c, err := dial(next); err != nil {
		t.Fatalf("new password: %v", err)
	} else {
		_ = c.Close()
	}
	// A wrong current password changes nothing.
	c, err = dial(next)
	if err != nil {
		t.Fatal(err)
	}
	res, reason = runPasswd(context.Background(), c, "wrong-"+next, "Another-Pass-123456789")
	_ = c.Close()
	if res != passwdUnchanged {
		t.Fatalf("wrong current: %v %s", res, reason)
	}
	t.Logf("wrong current password: %s", reason)
	// Back to the original password.
	if c, err = dial(next); err != nil {
		t.Fatal(err)
	}
	if res, reason := runPasswd(context.Background(), c, next, pw); res != passwdChanged {
		t.Fatalf("restore: %v %s", res, reason)
	}
}

// TestKeyCommandsLive replaces an account's key on a real OpenSSH server
// named by BASTION_ROTATION_KEY_TARGET (address), BASTION_ROTATION_USER
// and BASTION_ROTATION_KEY (its private key), as a key rotation does, then
// puts the original key back; skipped without them.
func TestKeyCommandsLive(t *testing.T) {
	addr, user, pemKey := os.Getenv("BASTION_ROTATION_KEY_TARGET"), os.Getenv("BASTION_ROTATION_USER"), os.Getenv("BASTION_ROTATION_KEY")
	if addr == "" {
		t.Skip("set BASTION_ROTATION_KEY_TARGET")
	}
	current, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		t.Fatal(err)
	}
	next, _ := keyPair(t)
	dial := func(s ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) // #nosec G106 -- a test target
	}
	ctx := context.Background()
	swap := func(from, to ssh.Signer) {
		t.Helper()
		c, err := dial(from)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		file, err := readAuthorizedKeys(ctx, c, keyShell{})
		if err != nil {
			t.Fatal(err)
		}
		added, ok := addKey(file, from.PublicKey(), to.PublicKey())
		if !ok {
			t.Fatalf("key not listed in %q", file)
		}
		if err := writeAuthorizedKeys(ctx, c, keyShell{}, file, added); err != nil {
			t.Fatal(err)
		}
		vc, err := dial(to)
		if err != nil {
			t.Fatalf("the new key: %v", err)
		}
		defer func() { _ = vc.Close() }()
		if err := removeKey(ctx, vc, keyShell{}, from.PublicKey()); err != nil {
			t.Fatal(err)
		}
		if c, err := dial(from); err == nil {
			_ = c.Close()
			t.Fatal("the old key still signs in")
		}
	}
	swap(current, next)
	swap(next, current)
}

// TestPushLive pushes secrets through a privileged account on a real
// OpenSSH server named by BASTION_PUSH_TARGET (address),
// BASTION_PUSH_ADMIN and BASTION_PUSH_ADMIN_PASSWORD (an account that
// runs sudo with its password): it creates an account with a password,
// then gives it a key, then another, and creates a second account with a
// key only; skipped without them.
func TestPushLive(t *testing.T) {
	addr, admin, pw := os.Getenv("BASTION_PUSH_TARGET"), os.Getenv("BASTION_PUSH_ADMIN"), os.Getenv("BASTION_PUSH_ADMIN_PASSWORD")
	if addr == "" {
		t.Skip("set BASTION_PUSH_TARGET")
	}
	user := "bastpush" + time.Now().Format("150405")
	push := func(typ, next string, create bool) (string, string) {
		t.Helper()
		return pushLive(t, addr, admin, pw, user, typ, next, create)
	}
	if outcome, reason := push("password", "Pushed-Pass-0123456789xyz", false); outcome != rotationFailed || reason != reasonPushMissing {
		t.Fatalf("missing account: %s %s", outcome, reason)
	}
	if outcome, reason := push("password", "Pushed-Pass-0123456789xyz", true); outcome != rotationSucceeded || reason != "" {
		t.Fatalf("password: %s %s", outcome, reason)
	}
	k1, k1PEM := keyPair(t)
	if outcome, reason := push(credentialSSHKey, k1PEM, false); outcome != rotationSucceeded || reason != "" {
		t.Fatalf("first key: %s %s", outcome, reason)
	}
	_, k2PEM := keyPair(t)
	if outcome, reason := push(credentialSSHKey, k2PEM, false); outcome != rotationSucceeded || reason != "" {
		t.Fatalf("second key: %s %s", outcome, reason)
	}
	// The first key was the gateway's: it went with the second.
	if c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(k1)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}); err == nil { // #nosec G106 -- a test target
		_ = c.Close()
		t.Fatal("the first key still signs in")
	}
	// An account created for a key alone signs in with it (not locked).
	user += "k"
	if outcome, reason := push(credentialSSHKey, k2PEM, true); outcome != rotationSucceeded || reason != "" {
		t.Fatalf("created with a key: %s %s", outcome, reason)
	}
	t.Logf("pushed to %s", user)
}

// pushLive pushes next to user on addr through admin.
func pushLive(t *testing.T, addr, admin, pw, user, typ, next string, create bool) (string, string) {
	t.Helper()
	g := grantFor(t, addr)
	g.Mode, g.Username = "rotate", admin
	g.Credential = openbao.WrappedSecret{Token: "s.admin", Path: "orgs/o1/accounts/a1", Version: 1}
	g.Rotation = &RotationGrant{ID: "r1", NewPassword: openbao.WrappedSecret{Token: "s.next", Path: "orgs/o1/accounts/a2", Version: 1},
		Push: &PushAccount{AccountID: "a2", Username: user, CredentialType: typ, Create: create}}
	field := "password"
	if typ == credentialSSHKey {
		field = "private_key"
	}
	s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, HostKey: signer(t), DialTimeout: 5 * time.Second,
		Vault: keyVault{"s.admin": {"password": pw}, "s.next": {field: next}},
		Log:   slog.New(slog.NewTextHandler(os.Stderr, nil))}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	outcome, reason, err := s.rotate(ctx, g, s.Log, func() {})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	return outcome, reason
}
