// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// pushUser is an account of a pushTarget.
type pushUser struct {
	password string
	keys     []byte // its authorized_keys; nil: none
}

// pushTarget is an SSH server with accounts, one of them privileged
// (admin), which runs the gateway's push commands the way a POSIX target
// would: sudo, su, the ensure script, chpasswd and the key scripts.
type pushTarget struct {
	mu    sync.Mutex
	users map[string]*pushUser
	admin string
	// sudo is how admin runs commands as root: "nopasswd", "password" or
	// "" (not at all). root needs none.
	sudo string
	// noPasswordSignIn: sshd refuses passwords (keys only).
	noPasswordSignIn bool
	// failChpasswd: chpasswd refuses.
	failChpasswd bool
	// keysElsewhere: sshd reads the keys of app elsewhere, not from its
	// authorized_keys.
	keysElsewhere bool
	// ca signs the certificates sshd accepts (TrustedUserCAKeys); nil: none.
	ca       ssh.PublicKey
	commands []string
}

func (k *pushTarget) signIn(user string, check func(*pushUser) bool) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	u, ok := k.users[user]
	return ok && check(u)
}

func (k *pushTarget) serve(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if !k.noPasswordSignIn && k.signIn(m.User(), func(u *pushUser) bool { return u.password != "" && u.password == string(pw) }) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if _, ok := key.(*ssh.Certificate); ok && k.ca != nil {
				return (&ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), k.ca.Marshal()) }}).Authenticate(m, key)
			}
			if k.signIn(m.User(), func(u *pushUser) bool {
				if k.keysElsewhere && m.User() == "app" {
					return false
				}
				for line := range bytes.SplitSeq(u.keys, []byte("\n")) {
					if a, _, ok := authorizedLine(line); ok && bytes.Equal(a.Marshal(), key.Marshal()) {
						return true
					}
				}
				return false
			}) {
				return &ssh.Permissions{Extensions: map[string]string{"user": m.User()}}, nil
			}
			return nil, errors.New("denied")
		},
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
					return
				}
				defer func() { _ = sc.Close() }()
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, err := nch.Accept()
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range creqs {
							if r.Type != "exec" {
								_ = r.Reply(false, nil)
								continue
							}
							var p struct{ Command string }
							_ = ssh.Unmarshal(r.Payload, &p)
							_ = r.Reply(true, nil)
							status := k.run(sc.User(), p.Command, bufio.NewReader(ch), ch)
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							return
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// run runs command for the account as, as a target would.
func (k *pushTarget) run(as, command string, stdin *bufio.Reader, stdout io.Writer) uint32 {
	k.mu.Lock()
	k.commands = append(k.commands, command)
	k.mu.Unlock()
	root := as == "root"
	switch {
	case command == "sudo -n true":
		if k.sudo == "nopasswd" {
			return 0
		}
		return 1
	case strings.HasPrefix(command, "sudo -n "):
		if k.sudo != "nopasswd" {
			return 1
		}
		command, root = strings.TrimPrefix(command, "sudo -n "), true
	case strings.HasPrefix(command, "sudo -k -S -p '' "):
		line, _ := stdin.ReadString('\n')
		k.mu.Lock()
		ok := k.sudo == "password" && strings.TrimSuffix(line, "\n") == k.users[as].password
		k.mu.Unlock()
		if !ok {
			return 1
		}
		command, root = strings.TrimPrefix(command, "sudo -k -S -p '' "), true
	}
	if !root {
		return 126
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case command == "true":
		return 0
	case strings.HasPrefix(command, "sh -c '"+ensureScript+"' sh "):
		f := strings.Fields(strings.TrimPrefix(command, "sh -c '"+ensureScript+"' sh "))
		if _, ok := k.users[f[0]]; ok {
			return 0
		}
		if f[1] == "keep" {
			return 10
		}
		k.users[f[0]] = &pushUser{}
		return 0
	case command == "chpasswd":
		b, _ := io.ReadAll(stdin)
		user, pw, ok := strings.Cut(strings.TrimSuffix(string(b), "\n"), ":")
		u := k.users[user]
		if !ok || u == nil || k.failChpasswd {
			return 1
		}
		u.password = pw
		return 0
	case strings.HasPrefix(command, "su -s /bin/sh -c '"):
		rest := strings.TrimPrefix(command, "su -s /bin/sh -c '")
		i := strings.LastIndex(rest, "' ")
		script, user := rest[:i], rest[i+2:]
		u := k.users[user]
		if u == nil {
			return 1
		}
		switch {
		case script == keyDirScript:
			if u.keys == nil {
				u.keys = []byte{}
			}
			return 0
		case script == readKeysScript:
			if u.keys == nil {
				return 1
			}
			_, _ = stdout.Write(u.keys)
			return 0
		case strings.HasPrefix(script, "umask 077;"):
			m := sizeArg.FindStringSubmatch(script)
			sum := sumArg.FindStringSubmatch(script)
			b, _ := io.ReadAll(stdin)
			size, _ := strconv.Atoi(m[1])
			if len(b) != size {
				return 5
			}
			if sum[1] != strconv.FormatUint(uint64(posixCksum(u.keys)), 10) || sum[2] != strconv.Itoa(len(u.keys)) {
				return 6
			}
			u.keys = b
			return 0
		}
	}
	return 127
}

// pushOn pushes next (a password, or a key in the OpenSSH format) to the
// account target of k through admin, signed in with adminSecret.
func pushOn(t *testing.T, k *pushTarget, adminType, adminSecret, targetType, next string, create bool) (string, string) {
	t.Helper()
	addr := k.serve(t)
	g := grantFor(t, addr)
	g.Mode, g.Username, g.CredentialType = "rotate", k.admin, adminType
	g.Credential = openbao.WrappedSecret{Token: "s.admin", Path: "orgs/o1/accounts/a1", Version: 1}
	g.Rotation = &RotationGrant{ID: "r1", NewPassword: openbao.WrappedSecret{Token: "s.next", Path: "orgs/o1/accounts/a2", Version: 1},
		Push: &PushAccount{AccountID: "a2", Username: "app", CredentialType: targetType, Create: create}}
	field := func(typ string) string {
		if typ == credentialSSHKey {
			return "private_key"
		}
		return "password"
	}
	s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, HostKey: signer(t), DialTimeout: 5 * time.Second,
		Vault: keyVault{"s.admin": {field(adminType): adminSecret}, "s.next": {field(targetType): next}},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	outcome, reason, err := s.rotate(ctx, g, s.Log, func() {})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range k.commands {
		if strings.Contains(c, next) || strings.Contains(c, adminSecret) {
			t.Fatalf("a secret on a command line: %q", c)
		}
	}
	return outcome, reason
}

// pushCertVault opens the secrets of a keyVault and issues the certificates
// of a certVault.
type pushCertVault struct {
	keyVault
	cert *certVault
}

func (v pushCertVault) UnwrapSSHCertificate(ctx context.Context, w openbao.WrappedSSHCertificate) (ssh.Signer, *ssh.Certificate, error) {
	return v.cert.UnwrapSSHCertificate(ctx, w)
}

// TestPushThroughCertificateAccount (ADR-0153): a service account that signs
// in with a certificate has no secret, and sets another account's. The
// rotation of the certificate account itself is refused.
func TestPushThroughCertificateAccount(t *testing.T) {
	ca := newCA(t)
	k := &pushTarget{admin: "bastion", sudo: "nopasswd", ca: ca.PublicKey(),
		users: map[string]*pushUser{"bastion": {}, "app": {password: "old"}}}
	g := grantFor(t, k.serve(t))
	g.Mode, g.Username, g.CredentialType, g.Credential = "rotate", "bastion", credentialCertificate, openbao.WrappedSecret{}
	g.SSHCertificate = &openbao.WrappedSSHCertificate{Token: "s.cert", Principal: "bastion", KeyID: "bastionos:alice:c1"}
	g.Rotation = &RotationGrant{ID: "r1", NewPassword: openbao.WrappedSecret{Token: "s.next", Path: "orgs/o1/accounts/a2", Version: 1},
		Push: &PushAccount{AccountID: "a2", Username: "app", CredentialType: "password"}}
	cp := &claimingCP{fakeCP: &fakeCP{ended: make(chan string, 10)}}
	s := &Server{CP: cp, HostKey: signer(t), DialTimeout: 5 * time.Second,
		Vault: pushCertVault{keyVault: keyVault{"s.next": {"password": "new-Secret-1"}}, cert: &certVault{fakeVault: fakeVault{used: map[string]bool{}}, ca: ca}},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.headlessRotate(context.Background(), g, s.Log)
	if got := cp.reported(); len(got) != 1 || got[0] != g.ID+":succeeded:" {
		t.Fatalf("reported %v", got)
	}
	if !k.signIn("app", func(u *pushUser) bool { return u.password == "new-Secret-1" }) {
		t.Fatal("the password was not changed")
	}
	g.Rotation = &RotationGrant{ID: "r2"}
	if mayRotate(g) {
		t.Fatal("a certificate account's own rotation is accepted")
	}
}

// TestPushPassword (ADR-0086): a password is set with chpasswd as root,
// through sudo with or without a password, and checked by signing in.
func TestPushPassword(t *testing.T) {
	const next = "New-Pass:word-1234567890"
	newTarget := func(sudo string) *pushTarget {
		return &pushTarget{admin: "ops", sudo: sudo, users: map[string]*pushUser{
			"ops": {password: "ops-pw"}, "app": {password: "old-pw"}, "root": {}}}
	}
	for _, sudo := range []string{"nopasswd", "password"} {
		t.Run("sudo "+sudo, func(t *testing.T) {
			k := newTarget(sudo)
			outcome, reason := pushOn(t, k, "password", "ops-pw", "password", next, false)
			if outcome != rotationSucceeded || reason != "" || k.users["app"].password != next {
				t.Fatalf("%s %s %q", outcome, reason, k.users["app"].password)
			}
		})
	}
	t.Run("as root", func(t *testing.T) {
		k := newTarget("")
		k.admin, k.users["root"].password = "root", "root-pw"
		if outcome, reason := pushOn(t, k, "password", "root-pw", "password", next, false); outcome != rotationSucceeded || reason != "" {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("no sudo", func(t *testing.T) {
		k := newTarget("")
		outcome, reason := pushOn(t, k, "password", "ops-pw", "password", next, false)
		if outcome != rotationFailed || reason != reasonPushSudo || k.users["app"].password != "old-pw" {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("missing account", func(t *testing.T) {
		k := newTarget("nopasswd")
		delete(k.users, "app")
		if outcome, reason := pushOn(t, k, "password", "ops-pw", "password", next, false); outcome != rotationFailed || reason != reasonPushMissing {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("created", func(t *testing.T) {
		k := newTarget("nopasswd")
		delete(k.users, "app")
		outcome, reason := pushOn(t, k, "password", "ops-pw", "password", next, true)
		if outcome != rotationSucceeded || reason != "" || k.users["app"] == nil || k.users["app"].password != next {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("chpasswd refuses", func(t *testing.T) {
		k := newTarget("nopasswd")
		k.failChpasswd = true
		if outcome, reason := pushOn(t, k, "password", "ops-pw", "password", next, false); outcome != rotationFailed || reason != reasonPushFailed {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("password sign-in refused", func(t *testing.T) {
		// Through a key account: the target signs in by key only, so the
		// new password is set but not checked.
		admin, adminPEM := keyPair(t)
		k := newTarget("nopasswd")
		k.noPasswordSignIn = true
		k.users["ops"].keys = []byte(authorizedLineOf(admin) + "\n")
		outcome, reason := pushOn(t, k, credentialSSHKey, adminPEM, "password", next, false)
		if outcome != rotationSucceeded || reason != reasonPushUnverified || k.users["app"].password != next {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
}

// TestPushKey: a key is added to the account's authorized_keys as that
// account, checked, then the keys the gateway wrote before go; lines it
// did not write stay.
func TestPushKey(t *testing.T) {
	admin, adminPEM := keyPair(t)
	old, _ := keyPair(t)
	hand, _ := keyPair(t)
	next, nextPEM := keyPair(t)
	newTarget := func() *pushTarget {
		return &pushTarget{admin: "ops", sudo: "nopasswd", users: map[string]*pushUser{
			"ops": {keys: []byte(authorizedLineOf(admin) + "\n")},
			"app": {keys: []byte(authorizedLineOf(old) + " bastionos\n" + authorizedLineOf(hand) + " by hand\n")}}}
	}
	t.Run("replaced", func(t *testing.T) {
		k := newTarget()
		outcome, reason := pushOn(t, k, credentialSSHKey, adminPEM, credentialSSHKey, nextPEM, false)
		want := authorizedLineOf(hand) + " by hand\n" + authorizedLineOf(next) + " bastionos\n"
		if outcome != rotationSucceeded || reason != "" || string(k.users["app"].keys) != want {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.users["app"].keys)
		}
	})
	t.Run("created", func(t *testing.T) {
		k := newTarget()
		delete(k.users, "app")
		outcome, reason := pushOn(t, k, credentialSSHKey, adminPEM, credentialSSHKey, nextPEM, true)
		if outcome != rotationSucceeded || reason != "" || string(k.users["app"].keys) != authorizedLineOf(next)+" bastionos\n" {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.users["app"].keys)
		}
	})
	t.Run("new key refused", func(t *testing.T) {
		// Its line goes again, even when it was the only one.
		k := newTarget()
		k.keysElsewhere = true
		k.users["app"].keys = []byte{}
		outcome, reason := pushOn(t, k, credentialSSHKey, adminPEM, credentialSSHKey, nextPEM, false)
		if outcome != rotationFailed || reason != reasonKeyRefused || len(k.users["app"].keys) != 0 {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.users["app"].keys)
		}
	})
	t.Run("username refused", func(t *testing.T) {
		k := newTarget()
		addr := k.serve(t)
		g := grantFor(t, addr)
		g.Rotation = &RotationGrant{ID: "r1", Push: &PushAccount{AccountID: "a2", Username: "app; reboot", CredentialType: credentialSSHKey}}
		s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		if outcome, reason, _ := s.rotate(context.Background(), g, s.Log, func() {}); outcome != rotationFailed || reason != reasonPushUsername {
			t.Fatalf("%s %s", outcome, reason)
		}
		if len(k.commands) != 0 {
			t.Fatalf("ran %q", k.commands)
		}
	})
}

func TestAppendDropManagedKeys(t *testing.T) {
	a, _ := keyPair(t)
	b, _ := keyPair(t)
	file := []byte(`from="10.0.0.1" ` + authorizedLineOf(a) + " bastionos")
	added := appendKey(file, a.PublicKey())
	if want := string(file) + "\n" + authorizedLineOf(a) + " bastionos\n"; string(added) != want {
		t.Fatalf("added %q", added)
	}
	if appendKey(added, a.PublicKey()) != nil {
		t.Fatal("added twice")
	}
	kept, removed := dropManagedKeys(append(added, authorizedLineOf(b)+" bastionos\n"...), a.PublicKey())
	if !removed || string(kept) != string(added) {
		t.Fatalf("kept %q", kept)
	}
}
