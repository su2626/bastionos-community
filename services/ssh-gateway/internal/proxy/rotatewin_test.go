// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// winTarget is an OpenSSH for Windows server whose accounts' passwords
// the gateway's PowerShell scripts change, as Windows would.
type winTarget struct {
	mu        sync.Mutex
	passwords map[string]string
	admin     string
	// policy: the password policy refuses new passwords.
	policy bool
	// drop: the connection is lost once the script read its input, after
	// the change when changed is true.
	drop, changed bool
	// noPowerShell: powershell.exe is not found (cmd.exe's 9009).
	noPowerShell bool
	commands     []string
}

func (w *winTarget) serve(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if p, ok := w.passwords[m.User()]; ok && p == string(pw) {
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
							status, lost := w.run(sc.User(), p.Command, bufio.NewReader(ch), ch)
							if lost {
								_ = sc.Close()
								return
							}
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

// decodeScript returns the script of a powershell command line.
func decodeScript(command string) (string, bool) {
	enc, ok := strings.CutPrefix(command, "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ")
	if !ok {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u)), true
}

func (w *winTarget) run(as, command string, stdin *bufio.Reader, stdout io.Writer) (uint32, bool) {
	w.mu.Lock()
	w.commands = append(w.commands, command)
	w.mu.Unlock()
	if w.noPowerShell {
		return 9009, false
	}
	script, ok := decodeScript(command)
	if !ok {
		return 1, false
	}
	line := func() string {
		s, _ := stdin.ReadString('\n')
		return strings.TrimSuffix(s, "\n")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch script {
	case winChangeScript:
		old, next := line(), line()
		switch {
		case w.drop:
			if w.changed {
				w.passwords[as] = next
			}
			return 0, true
		case w.passwords[as] != old:
			_, _ = io.WriteString(stdout, "hresult=80070056\r\n")
			return winExitCurrent, false
		case w.policy:
			_, _ = io.WriteString(stdout, "hresult=800708c5\r\n")
			return winExitPolicy, false
		}
		w.passwords[as] = next
		return 0, false
	case winPushScript:
		user, next, mode := line(), line(), line()
		if as != w.admin {
			return winExitFailed, false
		}
		if _, ok := w.passwords[user]; !ok && mode != "create" {
			return winExitMissing, false
		}
		w.passwords[user] = next
		return 0, false
	}
	return 1, false
}

// rotateOn rotates the password of account (or pushes it through admin)
// on w.
func rotateOn(t *testing.T, w *winTarget, account, next string, push, create bool) (string, string) {
	t.Helper()
	addr := w.serve(t)
	g := grantFor(t, addr)
	g.Mode, g.Username, g.CredentialType = "rotate", account, "password"
	g.Credential = openbao.WrappedSecret{Token: "s.current", Path: "orgs/o1/accounts/a1", Version: 1}
	g.Rotation = &RotationGrant{ID: "r1", Method: rotationMethodWindows,
		NewPassword: openbao.WrappedSecret{Token: "s.next", Path: "orgs/o1/accounts/a1", Version: 2}}
	current := w.passwords[account]
	if push {
		g.Username = w.admin
		current = w.passwords[w.admin]
		g.Rotation.NewPassword.Path = "orgs/o1/accounts/a2"
		g.Rotation.Push = &PushAccount{AccountID: "a2", Username: account, CredentialType: "password", Create: create}
	}
	s := &Server{CP: &fakeCP{ended: make(chan string, 10)}, HostKey: signer(t), DialTimeout: 5 * time.Second,
		Vault: keyVault{"s.current": {"password": current}, "s.next": {"password": next}},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	outcome, reason, err := s.rotate(ctx, g, s.Log, func() {})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.commands {
		if strings.Contains(c, next) || strings.Contains(c, current) {
			t.Fatalf("a secret on a command line: %q", c)
		}
	}
	return outcome, reason
}

// TestWindowsRotation (ADR-0139): the account's own password changed by
// PowerShell over OpenSSH, checked by signing in; refusals and a lost
// connection settled by which password signs in.
func TestWindowsRotation(t *testing.T) {
	const next = "N3w-Pass#word.2026xyzAB"
	newTarget := func() *winTarget {
		return &winTarget{admin: "Administrator", passwords: map[string]string{"Administrator": "admin-pw", "alice": "old-pw"}}
	}
	cases := []struct {
		name            string
		set             func(*winTarget)
		outcome, reason string
		password        string
	}{
		{"changed", func(*winTarget) {}, rotationSucceeded, "", next},
		{"policy", func(w *winTarget) { w.policy = true }, rotationFailed, reasonWinPolicy, "old-pw"},
		{"no powershell", func(w *winTarget) { w.noPowerShell = true }, rotationFailed, reasonWinShell, "old-pw"},
		{"lost after the change", func(w *winTarget) { w.drop, w.changed = true, true }, rotationSucceeded, "", next},
		{"lost before the change", func(w *winTarget) { w.drop = true }, rotationFailed, reasonWinLost, "old-pw"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newTarget()
			c.set(w)
			outcome, reason := rotateOn(t, w, "alice", next, false, false)
			if outcome != c.outcome || reason != c.reason || w.passwords["alice"] != c.password {
				t.Fatalf("%s %s %q", outcome, reason, w.passwords["alice"])
			}
		})
	}
	t.Run("push", func(t *testing.T) {
		w := newTarget()
		if outcome, reason := rotateOn(t, w, "alice", next, true, false); outcome != rotationSucceeded || reason != "" || w.passwords["alice"] != next {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
	t.Run("push missing", func(t *testing.T) {
		w := newTarget()
		delete(w.passwords, "alice")
		if outcome, reason := rotateOn(t, w, "alice", next, true, false); outcome != rotationFailed || reason != reasonPushMissing {
			t.Fatalf("%s %s", outcome, reason)
		}
		if outcome, reason := rotateOn(t, w, "alice", next, true, true); outcome != rotationSucceeded || reason != "" {
			t.Fatalf("created: %s %s", outcome, reason)
		}
	})
	t.Run("push to a domain account", func(t *testing.T) {
		w := newTarget()
		if outcome, reason := rotateOn(t, w, `CORP\alice`, next, true, false); outcome != rotationFailed || reason != reasonPushUsername {
			t.Fatalf("%s %s", outcome, reason)
		}
	})
}

func TestHresultOf(t *testing.T) {
	if h := hresultOf("garbage\r\nhresult=800708c5\r\n"); h != "800708c5" {
		t.Fatal(h)
	}
	if h := hresultOf("hresult=secret password"); h != "" {
		t.Fatal(h)
	}
}
