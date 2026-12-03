// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakePasswd serves one SSH session whose command plays script: each
// prompt is written, then a line is read as the answer; after the last
// prompt the session exits with status, or hangs when status < 0.
func fakePasswd(t *testing.T, prompts []string, status int) *ssh.Client {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nch := range chans {
			ch, creqs, err := nch.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range creqs {
					_ = r.Reply(r.Type == "pty-req" || r.Type == "exec", nil)
					if r.Type != "exec" {
						continue
					}
					go func() {
						in := bufio.NewReader(ch)
						for _, p := range prompts {
							if _, err := ch.Write([]byte(p)); err != nil {
								return
							}
							if _, err := in.ReadString('\n'); err != nil {
								return
							}
						}
						if status < 0 {
							return // hangs until the client closes
						}
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{uint32(status)}))
						_ = ch.Close()
					}()
				}
			}()
		}
	}()
	c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User: "deploy", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestRunPasswdOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		prompts []string
		status  int
		want    passwdResult
		reason  string
	}{
		{"changed", []string{"Current password: ", "New password: ", "Retype new password: "}, 0, passwdChanged, ""},
		{"refused", []string{"Current password: ", "New password: ", "Retype new password: "}, 1, passwdUnchanged, reasonPasswdFailed},
		{"wrong prompt before the new password", []string{"Current password: ", "Current password: "}, -1, passwdUnchanged, reasonPasswdPrompts},
		// Cut short after the new password went twice: the target may have
		// taken it.
		{"unexpected prompt after the new password", []string{"Current password: ", "New password: ", "Retype new password: ", "New password: "}, -1, passwdUnknown, reasonPasswdPrompts},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := runPasswd(t.Context(), fakePasswd(t, tc.prompts, tc.status), "old-pw", "new-pw")
			if got != tc.want || reason != tc.reason {
				t.Errorf("runPasswd = %v %q, want %v %q", got, reason, tc.want, tc.reason)
			}
		})
	}
}
