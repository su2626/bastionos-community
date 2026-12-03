// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// jumpServer is an SSH server that accepts root/root-pw (the fake vault's
// password) and opens direct-tcpip channels to the address asked for,
// counting them.
func jumpServer(t *testing.T, key ssh.Signer, opened *atomic.Int32) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if m.User() == "root" && string(pw) == "root-pw" {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(key)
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
					if nch.ChannelType() != "direct-tcpip" {
						_ = nch.Reject(ssh.Prohibited, "only direct-tcpip")
						continue
					}
					var p struct {
						Host       string
						Port       uint32
						OriginHost string
						OriginPort uint32
					}
					if ssh.Unmarshal(nch.ExtraData(), &p) != nil {
						_ = nch.Reject(ssh.ConnectionFailed, "bad request")
						continue
					}
					tc, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
					if err != nil {
						_ = nch.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, creqs, err := nch.Accept()
					if err != nil {
						_ = tc.Close()
						continue
					}
					opened.Add(1)
					go ssh.DiscardRequests(creqs)
					go func() {
						_, _ = io.Copy(ch, tc)
						_ = ch.CloseWrite()
						_ = ch.Close()
					}()
					go func() {
						_, _ = io.Copy(tc, ch)
						_ = tc.Close()
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func jumpGrant(t *testing.T, target, jump string) Grant {
	t.Helper()
	g := grantFor(t, target)
	host, port, _ := net.SplitHostPort(jump)
	p, _ := strconv.Atoi(port)
	g.Jump = &Jump{AssetID: "j1", AccountID: "ja1", AssetName: "jump-01", Address: host, Port: p, Username: "root",
		CredentialType: "password", Credential: openbao.WrappedSecret{Token: "s.jump", Path: "orgs/o1/accounts/ja1", Version: 1}}
	return g
}

// A target of a zone is reached through the jump host (ADR-0040): both
// host keys are checked, each as its own.
func TestJumpHost(t *testing.T) {
	var opened atomic.Int32
	targetKey, jumpKey := signer(t), signer(t)
	// The target listens on loopback; the gateway's dialer refuses it, so
	// only the jump host can reach it.
	target := targetServer(t, targetKey)
	jump := jumpServer(t, jumpKey, &opened)
	g := startGateway(t, jumpGrant(t, target, jump), func(s *Server) {
		d := &net.Dialer{}
		s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == target {
				return nil, errors.New("the target is not reachable from the gateway")
			}
			return d.DialContext(ctx, network, addr)
		}
	})
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s := mustSession(t, c)
	s.Stdout = &out
	var exit *ssh.ExitError
	if err := s.Run("id"); !errors.As(err, &exit) || exit.ExitStatus() != 3 || out.String() != "ran: id" {
		t.Fatalf("run: %v %q", err, out.String())
	}
	if opened.Load() != 1 {
		t.Fatalf("channels through the jump host: %d", opened.Load())
	}
	calls := g.cp.Calls()
	if !strings.Contains(calls, "jump-host-key") || !strings.Contains(calls, ",host-key") {
		t.Fatalf("calls %s", calls)
	}
	if g.cp.jumpTrusted != authorizedKey(jumpKey) || g.cp.trusted != authorizedKey(targetKey) {
		t.Fatal("host keys reported for the wrong host")
	}
	_ = c.Close()
	if r := waitEnd(t, g.cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
}

func authorizedKey(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func TestJumpHostKeyMismatch(t *testing.T) {
	var opened atomic.Int32
	g := startGateway(t, jumpGrant(t, targetServer(t, signer(t)), jumpServer(t, signer(t), &opened)))
	g.cp.jumpMismatch = true
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	s := mustSession(t, c)
	s.Stderr = &errOut
	err = s.Run("id")
	if err == nil || !strings.Contains(errOut.String(), "jump host changed") {
		t.Fatalf("got %v %q", err, errOut.String())
	}
	if r := waitEnd(t, g.cp); r != "failed:jump_host_key_mismatch" {
		t.Fatalf("end %q", r)
	}
	if opened.Load() != 0 || strings.Contains(g.cp.Calls(), "start") {
		t.Fatalf("went on: %d %s", opened.Load(), g.cp.Calls())
	}
}

// The jump credential must be the jump account's own (or its template's):
// a grant naming another secret is refused before unwrapping.
func TestJumpCredentialForAnotherAccount(t *testing.T) {
	var opened atomic.Int32
	gr := jumpGrant(t, targetServer(t, signer(t)), jumpServer(t, signer(t), &opened))
	gr.Jump.Credential.Path = "orgs/o1/accounts/a1"
	g := startGateway(t, gr)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mustSession(t, c).Run("id"); err == nil {
		t.Fatal("connected")
	}
	if r := waitEnd(t, g.cp); r != "failed:target_unavailable" {
		t.Fatalf("end %q", r)
	}
	if strings.Contains(g.cp.Calls(), "host-key") {
		t.Fatalf("signed in on the jump host: %s", g.cp.Calls())
	}
}
