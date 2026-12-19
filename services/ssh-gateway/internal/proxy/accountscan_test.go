// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const scanPasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
# a comment
+nisuser::::::
alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash
backup:x:1001:1001::/home/backup:/bin/false
deploy:x:1002:1002::/home/deploy:/bin/sh
bad name:x:1003:1003::/home/x:/bin/sh
root:x:0:0:duplicate:/root:/bin/sh
root:x:0:
daemon:x:1:
sudo:x:27:alice
alice:x:1000:
docker:x:999:deploy,alice
wheel:x:10:deploy
`

func TestParseAccounts(t *testing.T) {
	got := parseAccounts([]byte(scanPasswd))
	names := make([]string, len(got))
	by := map[string]FoundAccount{}
	for i, a := range got {
		names[i] = a.Username
		by[a.Username] = a
	}
	if !slices.Equal(names, []string{"root", "daemon", "alice", "backup", "deploy"}) {
		t.Fatalf("names = %v", names)
	}
	if r := by["root"]; !r.Privileged || !r.Login || r.System || r.Home != "/root" || !slices.Equal(r.Groups, []string{"root"}) {
		t.Errorf("root = %+v", r)
	}
	if d := by["daemon"]; d.Login || !d.System || d.Privileged {
		t.Errorf("daemon = %+v", d)
	}
	if a := by["alice"]; !a.Privileged || !a.Login || a.System || !slices.Equal(a.Groups, []string{"alice", "sudo", "docker"}) {
		t.Errorf("alice = %+v", a)
	}
	if b := by["backup"]; b.Login || b.Privileged || !slices.Equal(b.Groups, []string{}) {
		t.Errorf("backup = %+v", b)
	}
	if d := by["deploy"]; !d.Privileged || !slices.Equal(d.Groups, []string{"docker", "wheel"}) || d.Shell != "/bin/sh" {
		t.Errorf("deploy = %+v", d)
	}
	if len(parseAccounts([]byte("garbage\n\x00:x:1:1::/:/bin/sh\n"))) != 0 {
		t.Error("garbage parsed")
	}
}

// scanTarget is an SSH server that accepts root/root-pw and answers the
// scan command with scanPasswd and any other with exit status 1.
func scanTarget(t *testing.T) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if m.User() == "root" && string(pw) == "root-pw" {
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
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range creqs {
							if r.Type != "exec" {
								_ = r.Reply(false, nil)
								continue
							}
							var cmd struct{ Command string }
							_ = ssh.Unmarshal(r.Payload, &cmd)
							_ = r.Reply(true, nil)
							status := uint32(1)
							if cmd.Command == scanCommand {
								_, _ = io.WriteString(ch, scanPasswd)
								status = 0
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							_ = ch.Close()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// scanningCP hands out the grants of queue and records the reports.
type scanningCP struct {
	*fakeCP
	mu      sync.Mutex
	queue   []Grant
	reports []string
	found   [][]FoundAccount
}

func (c *scanningCP) ClaimAccountScan(ctx context.Context, wait time.Duration) (Grant, bool, error) {
	c.mu.Lock()
	if len(c.queue) > 0 {
		g := c.queue[0]
		c.queue = c.queue[1:]
		c.mu.Unlock()
		return g, true, nil
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return Grant{}, false, ctx.Err()
	case <-time.After(min(wait, 20*time.Millisecond)):
		return Grant{}, false, nil
	}
}

func (c *scanningCP) AccountScan(_ context.Context, g Grant, outcome, reason string, accounts []FoundAccount) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reports = append(c.reports, g.ID+":"+outcome+":"+reason)
	c.found = append(c.found, accounts)
	return nil
}

func (c *scanningCP) reported() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.reports...)
}

// TestRunAccountScans (ADR-0140): the gateway claims scans, signs in,
// runs the fixed command and reports the accounts; a grant that is not a
// scan is refused and reported.
func TestRunAccountScans(t *testing.T) {
	addr := scanTarget(t)
	scan := grantFor(t, addr)
	scan.ID, scan.Mode, scan.AccountScan = "c-scan", "scan", &ScanGrant{ID: "s-1"}
	notScan := grantFor(t, addr)
	notScan.ID, notScan.Mode = "c-ssh", "ssh"
	denied := grantFor(t, addr)
	denied.ID, denied.Mode, denied.AccountScan, denied.Actions = "c-denied", "scan", &ScanGrant{ID: "s-2"}, []string{"download"}
	cp := &scanningCP{fakeCP: &fakeCP{ended: make(chan string, 10)}, queue: []Grant{notScan, denied, scan}}
	s := &Server{CP: cp, Vault: &fakeVault{used: map[string]bool{}}, HostKey: signer(t),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.RunAccountScans(ctx, 1)
		close(done)
	}()
	waitFor(t, func() bool { return len(cp.reported()) == 3 })
	cancel()
	<-done
	got := cp.reported()
	want := []string{"c-ssh:failed:control_plane_refused", "c-denied:failed:control_plane_refused", "c-scan:succeeded:"}
	if !slices.Equal(got, want) {
		t.Fatalf("reports = %v", got)
	}
	if n := len(cp.found[2]); n != 5 {
		t.Fatalf("found %d accounts", n)
	}
	// Without a control plane that hands them out, nothing runs.
	(&Server{CP: &fakeCP{}, Log: s.Log}).RunAccountScans(context.Background(), 2)
}

func TestParseAccountsManyGroups(t *testing.T) {
	// A privileged membership after the 64 groups kept still counts.
	var b strings.Builder
	b.WriteString("ops:x:1500:1500::/home/ops:/bin/bash\nops:x:1500:\n")
	for i := range 70 {
		fmt.Fprintf(&b, "g%d:x:%d:ops\n", i, 2000+i)
	}
	b.WriteString("sudo:x:27:ops\n")
	got := parseAccounts([]byte(b.String()))
	if len(got) != 1 || !got[0].Privileged || len(got[0].Groups) != 64 {
		t.Fatalf("ops = %+v", got)
	}
}

func TestScanCommandSessionNeverOpens(t *testing.T) {
	// A target that signs in but never answers the opening of a session:
	// the timeout ends the scan.
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer(t))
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
		_, _, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			return
		}
		ssh.DiscardRequests(reqs) // channels are never answered
	}()
	c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "x", HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // test target
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan string, 1)
	go func() {
		_, reason := runScanCommand(ctx, c)
		done <- reason
	}()
	select {
	case reason := <-done:
		if reason != reasonScanTimeout {
			t.Fatalf("reason = %q", reason)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan did not end")
	}
}
