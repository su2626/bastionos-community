// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// sftpServerBinary is the real OpenSSH sftp-server. A pkg/sftp server in Go
// cannot show what the fix changes: it turns FSETSTAT (by open handle) into
// a path operation, while only the C sftp-server pins the handle to the
// inode and leaves a symlink alone. BASTION_TEST_SFTP_SERVER names it, as CI
// does; the test is skipped where there is none, and fails in CI.
func sftpServerBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("BASTION_TEST_SFTP_SERVER"); p != "" {
		return p
	}
	for _, p := range []string{
		"/usr/lib/openssh/sftp-server",
		"/usr/libexec/sftp-server",
		"/usr/libexec/openssh/sftp-server",
		"/usr/lib/sftp-server",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("sftp-server"); err == nil {
		return p
	}
	if os.Getenv("CI") != "" {
		t.Fatal("no OpenSSH sftp-server: CI must provide it (BASTION_TEST_SFTP_SERVER)")
	}
	t.Skip("no OpenSSH sftp-server (install openssh-sftp-server to run this test)")
	return ""
}

// targetWithRealSFTP is an SSH server that accepts root/root-pw and serves
// its SFTP subsystem with the real OpenSSH sftp-server, on the real file
// system: unlike the in-memory server, it pins an open handle to its inode.
func targetWithRealSFTP(t *testing.T, key ssh.Signer) string {
	t.Helper()
	bin := sftpServerBinary(t)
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
							var sub struct{ Name string }
							if r.Type != "subsystem" || ssh.Unmarshal(r.Payload, &sub) != nil || sub.Name != "sftp" {
								_ = r.Reply(false, nil)
								continue
							}
							_ = r.Reply(true, nil)
							cmd := exec.Command(bin)
							cmd.Stdin = ch
							cmd.Stdout = ch
							cmd.Stderr = io.Discard
							go func() {
								_ = cmd.Run()
								_ = ch.Close()
							}()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// waitForPart returns the path of the ".bastionos-*.part" file a replacement
// writes beside its target, once it is there.
func waitForPart(t *testing.T, dir string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bastionos-") && strings.HasSuffix(e.Name(), ".part") {
				return filepath.Join(dir, e.Name())
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the part of the replacement never appeared")
	return ""
}

// TestWebFilesReplaceSymlinkNoEscalation proves the replacement sets the
// owner and rights on its open handle, never by path. A local user who owns
// the folder on the target puts a symlink to a file of someone else in the
// place of the part while it is written; a path-based chmod/chown, run by
// the root account the gateway uses, would follow it and, here, make a
// setuid copy of that file. The fix keeps to the handle, so the symlink's
// target is left as it was.
func TestWebFilesReplaceSymlinkNoEscalation(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(target, []byte("former"), 0o600); err != nil {
		t.Fatal(err)
	}
	// setuid, so the replacement puts the bit back after writing (swap).
	if err := os.Chmod(target, os.FileMode(0o755)|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(dir, "sentinel")
	if err := os.WriteFile(sentinel, []byte("belongs to someone else"), 0o644); err != nil {
		t.Fatal(err)
	}

	c, _, _ := openFiles(t, filesGrant(t, targetWithRealSFTP(t, signer(t))))

	// Start replacing a.txt. By the time "accept" comes back, the part is
	// on the target and the transfer waits for its content.
	const size = 64
	if a := c.ask(fileRequest{Type: "put", Path: target, Size: size}); a.Type != "accept" {
		t.Fatalf("put: %+v", a)
	}

	// The folder's owner swaps the part for a symlink to the sentinel.
	part := waitForPart(t, dir)
	if err := os.Remove(part); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, part); err != nil {
		t.Fatal(err)
	}

	// Let the upload finish; the result itself does not matter here.
	content := strings.Repeat("A", size)
	for i := 0; i < len(content); i += 4 {
		if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte(content[i:min(i+4, len(content))])); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.answer()

	fi, err := os.Lstat(sentinel)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("the sentinel became setuid (%v): the replacement followed a symlink by path", fi.Mode())
	}
}
