// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// keyVault unwraps the tokens it holds.
type keyVault map[string]map[string]string

func (v keyVault) UnwrapKV(_ context.Context, w openbao.WrappedSecret) (map[string]string, error) {
	s, ok := v[w.Token]
	if !ok {
		return nil, openbao.ErrWrapInvalid
	}
	return s, nil
}

// keyTarget is an SSH server whose root account signs in with the keys
// of its authorized_keys (or, when allow is set, with those keys only),
// and runs the gateway's two key commands on that file.
type keyTarget struct {
	mu    sync.Mutex
	file  []byte
	allow []ssh.PublicKey // when set, the keys that sign in, whatever the file says
	// cut is the number of bytes a write keeps of what it is sent (-1:
	// all of it).
	cut    int
	writes int
	// edit, when set, changes the file once as the next write arrives: a
	// concurrent edit.
	edit func([]byte) []byte
}

var (
	sizeArg = regexp.MustCompile(`-eq ([0-9]+) \]`)
	sumArg  = regexp.MustCompile(`= "([0-9]+) ([0-9]+)" \]`)
)

func (k *keyTarget) authorized(key ssh.PublicKey) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.allow != nil {
		for _, a := range k.allow {
			if bytes.Equal(a.Marshal(), key.Marshal()) {
				return true
			}
		}
		return false
	}
	for line := range bytes.SplitSeq(k.file, []byte("\n")) {
		if a, _, ok := authorizedLine(line); ok && bytes.Equal(a.Marshal(), key.Marshal()) {
			return true
		}
	}
	return false
}

func (k *keyTarget) run(command string, stdin io.Reader, stdout io.Writer) uint32 {
	switch {
	case command == readKeysCommand:
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.file == nil {
			return 1
		}
		_, _ = stdout.Write(k.file)
		return 0
	case strings.HasPrefix(command, "sh -c 'umask 077;"):
		m := sizeArg.FindStringSubmatch(command)
		if m == nil {
			return 2
		}
		size, _ := strconv.Atoi(m[1])
		b, _ := io.ReadAll(stdin)
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.edit != nil {
			k.file, k.edit = k.edit(k.file), nil
		}
		if k.cut >= 0 && k.cut < len(b) {
			b = b[:k.cut]
		}
		if len(b) != size {
			return 5
		}
		sum := sumArg.FindStringSubmatch(command)
		if sum == nil || sum[1] != strconv.FormatUint(uint64(posixCksum(k.file)), 10) || sum[2] != strconv.Itoa(len(k.file)) {
			return 6
		}
		k.file = b
		k.writes++
		return 0
	}
	return 127
}

func (k *keyTarget) serve(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() == "root" && k.authorized(key) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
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
							status := k.run(p.Command, ch, ch)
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

// keyPair is a new Ed25519 key, as a signer and in the OpenSSH format.
func keyPair(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	return s, string(pem.EncodeToMemory(block))
}

func authorizedLineOf(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

// rotateKeyOn rotates the key of root on k from current to next.
func rotateKeyOn(t *testing.T, k *keyTarget, current, next string) (string, string) {
	t.Helper()
	addr := k.serve(t)
	g := grantFor(t, addr)
	g.Mode, g.CredentialType = "rotate", credentialSSHKey
	g.Credential = openbao.WrappedSecret{Token: "s.current", Path: "orgs/o1/accounts/a1", Version: 1}
	g.Rotation = &RotationGrant{ID: "r1", NewPassword: openbao.WrappedSecret{Token: "s.next", Path: "orgs/o1/accounts/a1", Version: 2}}
	s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, HostKey: signer(t), DialTimeout: 5 * time.Second,
		Vault: keyVault{"s.current": {"private_key": current}, "s.next": {"private_key": next}},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	outcome, reason, err := s.rotate(ctx, g, s.Log, func() {})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	return outcome, reason
}

// TestRotateKey (ADR-0085): the new key gets a twin of each line of the
// current one, options kept; the current key's lines go only once the
// new key signs in; every other line is kept as it was.
func TestRotateKey(t *testing.T) {
	cur, curPEM := keyPair(t)
	next, nextPEM := keyPair(t)
	other, _ := keyPair(t)
	original := "# managed by hand\nfrom=\"10.0.0.5\",no-pty " + authorizedLineOf(cur) + " old@laptop\n" + authorizedLineOf(other) + " other\n"

	t.Run("succeeded", func(t *testing.T) {
		k := &keyTarget{file: []byte(original), cut: -1}
		outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM)
		want := "# managed by hand\n" + authorizedLineOf(other) + " other\n" + `from="10.0.0.5",no-pty ` + authorizedLineOf(next) + " bastionos\n"
		if outcome != rotationSucceeded || reason != "" || string(k.file) != want || k.writes != 2 {
			t.Fatalf("%s %s, %d writes:\n%s", outcome, reason, k.writes, k.file)
		}
	})
	t.Run("new key refused", func(t *testing.T) {
		// The server reads its keys elsewhere: the new one never signs in.
		k := &keyTarget{file: []byte(original), cut: -1, allow: []ssh.PublicKey{cur.PublicKey()}}
		outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM)
		if outcome != rotationFailed || reason != reasonKeyRefused || string(k.file) != original {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.file)
		}
	})
	t.Run("current key not listed", func(t *testing.T) {
		file := authorizedLineOf(other) + "\n"
		k := &keyTarget{file: []byte(file), cut: -1, allow: []ssh.PublicKey{cur.PublicKey()}}
		outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM)
		if outcome != rotationFailed || reason != reasonKeyNotListed || string(k.file) != file || k.writes != 0 {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.file)
		}
	})
	t.Run("no authorized_keys", func(t *testing.T) {
		k := &keyTarget{cut: -1, allow: []ssh.PublicKey{cur.PublicKey()}}
		if outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM); outcome != rotationFailed || reason != reasonKeysUnreadable {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("write cut short", func(t *testing.T) {
		// What reached the target is shorter than what was sent: the file
		// is kept as it was.
		k := &keyTarget{file: []byte(original), cut: 10}
		outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM)
		if outcome != rotationFailed || reason != reasonKeyAddFailed || string(k.file) != original {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.file)
		}
	})
	t.Run("edited meanwhile", func(t *testing.T) {
		// A line added while the gateway edits the file is kept: the edit
		// is made again from what the file then holds.
		added := authorizedLineOf(other) + " added meanwhile\n"
		k := &keyTarget{file: []byte(original), cut: -1, edit: func(b []byte) []byte { return append(b, added...) }}
		outcome, reason := rotateKeyOn(t, k, curPEM, nextPEM)
		if outcome != rotationSucceeded || reason != "" || !strings.Contains(string(k.file), added) ||
			!strings.Contains(string(k.file), authorizedLineOf(next)) || strings.Contains(string(k.file), authorizedLineOf(cur)) {
			t.Fatalf("%s %s:\n%s", outcome, reason, k.file)
		}
	})
	t.Run("current key unavailable", func(t *testing.T) {
		k := &keyTarget{file: []byte(original), cut: -1}
		if outcome, reason := rotateKeyOn(t, k, "not a key", nextPEM); outcome != rotationFailed || reason != reasonRotationCredential {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
}

func TestAddDropKey(t *testing.T) {
	cur, _ := keyPair(t)
	next, _ := keyPair(t)
	// No final line break, the same key twice with the same options.
	file := authorizedLineOf(cur) + " a\n" + authorizedLineOf(cur) + " b"
	added, ok := addKey([]byte(file), cur.PublicKey(), next.PublicKey())
	if want := file + "\n" + authorizedLineOf(next) + " bastionos\n"; !ok || string(added) != want {
		t.Fatalf("added %q", added)
	}
	kept, removed := dropKey(added, cur.PublicKey())
	if want := authorizedLineOf(next) + " bastionos\n"; !removed || string(kept) != want {
		t.Fatalf("kept %q", kept)
	}
	if _, removed := dropKey(kept, cur.PublicKey()); removed {
		t.Fatal("removed twice")
	}
	if _, ok := addKey([]byte("# "+authorizedLineOf(cur)+"\n"), cur.PublicKey(), next.PublicKey()); ok {
		t.Fatal("a commented line taken for the key")
	}
}

func TestPosixCksum(t *testing.T) {
	for in, want := range map[string]uint32{
		"":    4294967295,
		"abc": 1219131554,
		"The quick brown fox jumps over the lazy dog": 2074844392,
		strings.Repeat("k", 70000):                    4066992951,
	} {
		if got := posixCksum([]byte(in)); got != want {
			t.Errorf("cksum of %d bytes: %d, want %d", len(in), got, want)
		}
	}
}
