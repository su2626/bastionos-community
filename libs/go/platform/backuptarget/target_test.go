// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package backuptarget

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/pkg/sftp"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"golang.org/x/crypto/ssh"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"bastionos-20261221T140000Z.tar.gpg", "a", "A_b-c.d"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", ".hidden", "a/b", "../x", "a b", "a\nb", "-x", strings.Repeat("a", 201)} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ak, sk := write("ak", "AKID"), write("sk", "secret")
	env := func(m map[string]string) *config.Loader {
		return config.NewWith(func(k string) (string, bool) { v, ok := m[k]; return v, ok })
	}

	l := env(map[string]string{
		"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_BUCKET": "b", "BASTION_BACKUP_S3_PREFIX": "/prod/bastion/",
		"BASTION_BACKUP_S3_ENDPOINT": "https://s3.example.com/", "BASTION_BACKUP_S3_ACCESS_KEY_FILE": ak, "BASTION_BACKUP_S3_SECRET_KEY_FILE": sk,
	})
	c := Load(l)
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
	if c.S3.Prefix != "prod/bastion" || c.S3.Endpoint != "https://s3.example.com" || c.S3.AccessKey != "AKID" || c.S3.SecretKey != "secret" {
		t.Fatalf("s3 config: %+v", c.S3)
	}

	pin := "SHA256:" + strings.Repeat("A", 43)
	for name, m := range map[string]map[string]string{
		"no target":          {},
		"unknown target":     {"BASTION_BACKUP_TARGET": "ftp"},
		"no bucket":          {"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_ACCESS_KEY_FILE": ak, "BASTION_BACKUP_S3_SECRET_KEY_FILE": sk},
		"inline secret":      {"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_BUCKET": "b", "BASTION_BACKUP_S3_ACCESS_KEY_FILE": ak, "BASTION_BACKUP_S3_SECRET_KEY": "x"},
		"prefix with ..":     {"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_BUCKET": "b", "BASTION_BACKUP_S3_PREFIX": "a/../b", "BASTION_BACKUP_S3_ACCESS_KEY_FILE": ak, "BASTION_BACKUP_S3_SECRET_KEY_FILE": sk},
		"bad endpoint":       {"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_BUCKET": "b", "BASTION_BACKUP_S3_ENDPOINT": "s3.example.com", "BASTION_BACKUP_S3_ACCESS_KEY_FILE": ak, "BASTION_BACKUP_S3_SECRET_KEY_FILE": sk},
		"sftp without pin":   {"BASTION_BACKUP_TARGET": "sftp", "BASTION_BACKUP_SFTP_HOST": "nas", "BASTION_BACKUP_SFTP_USER": "u", "BASTION_BACKUP_SFTP_PASSWORD_FILE": sk},
		"sftp without login": {"BASTION_BACKUP_TARGET": "sftp", "BASTION_BACKUP_SFTP_HOST": "nas", "BASTION_BACKUP_SFTP_USER": "u", "BASTION_BACKUP_SFTP_HOST_KEY": pin},
		"sftp dir with ..":   {"BASTION_BACKUP_TARGET": "sftp", "BASTION_BACKUP_SFTP_HOST": "nas", "BASTION_BACKUP_SFTP_USER": "u", "BASTION_BACKUP_SFTP_DIR": "../etc", "BASTION_BACKUP_SFTP_PASSWORD_FILE": sk, "BASTION_BACKUP_SFTP_HOST_KEY": pin},
	} {
		l := env(m)
		Load(l)
		if l.Err() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// exercise runs what bastionos backup does with a target: check, put,
// list, get, delete.
func exercise(t *testing.T, tg Target, size int) {
	t.Helper()
	ctx := context.Background()
	if err := tg.Check(ctx); err != nil {
		t.Fatalf("check: %v", err)
	}
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	names := []string{"bastionos-20261221T130000Z.tar.gpg", "bastionos-20261221T140000Z.tar.gpg"}
	for _, n := range names {
		if err := tg.Put(ctx, n, bytes.NewReader(data), int64(len(data))); err != nil {
			t.Fatalf("put %s: %v", n, err)
		}
		time.Sleep(1100 * time.Millisecond) // distinct modification times
	}
	// Replacing an archive keeps one object.
	if err := tg.Put(ctx, names[1], bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("put again: %v", err)
	}
	// A reader shorter than announced fails and leaves nothing.
	if err := tg.Put(ctx, "bastionos-short.tar.gpg", bytes.NewReader(data[:10]), int64(len(data))); err == nil {
		t.Fatal("a short archive was accepted")
	}
	objs, err := tg.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(objs) != 2 || objs[0].Name != names[0] || objs[1].Name != names[1] || objs[0].Size != int64(size) {
		t.Fatalf("list: %+v", objs)
	}
	var got bytes.Buffer
	if err := tg.Get(ctx, names[0], &got); err != nil {
		t.Fatalf("get: %v", err)
	}
	if sha256.Sum256(got.Bytes()) != sha256.Sum256(data) {
		t.Fatal("get: the archive came back different")
	}
	if err := tg.Get(ctx, "bastionos-missing.tar.gpg", io.Discard); err == nil {
		t.Fatal("get of a missing archive succeeded")
	}
	if err := tg.Get(ctx, "../etc/passwd", io.Discard); err == nil {
		t.Fatal("a path was accepted as a name")
	}
	for _, n := range append(names, "bastionos-missing.tar.gpg") {
		if err := tg.Delete(ctx, n); err != nil {
			t.Fatalf("delete %s: %v", n, err)
		}
	}
	if objs, err := tg.List(ctx); err != nil || len(objs) != 0 {
		t.Fatalf("after delete: %+v %v", objs, err)
	}
}

func TestS3(t *testing.T) {
	endpoint := os.Getenv("BASTION_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("BASTION_TEST_S3_ENDPOINT not set (CI starts a SeaweedFS)")
	}
	c := S3Config{
		Endpoint: endpoint, Region: "us-east-1", Bucket: fmt.Sprintf("backup-%d", time.Now().UnixNano()), Prefix: "site/a",
		PathStyle: true, AccessKey: os.Getenv("BASTION_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("BASTION_TEST_S3_SECRET_KEY"),
		PartSize: 5 << 20, // the smallest S3 takes, so that 11 MiB is a multipart upload
	}
	tg, err := newS3(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.s3.CreateBucket(context.Background(), &s3.CreateBucketInput{Bucket: &c.Bucket}); err != nil {
		t.Fatal(err)
	}
	exercise(t, tg, 11<<20)
}

func TestPartSize(t *testing.T) {
	tg := &s3Target{}
	if p := tg.partSize(1 << 30); p != minPartSize {
		t.Fatalf("1 GiB: %d", p)
	}
	// 1 TiB does not fit in 10 000 parts of 16 MiB.
	if p := tg.partSize(1 << 40); (int64(1)<<40)/p >= maxParts {
		t.Fatalf("1 TiB: %d-byte parts", p)
	}
}

// sftpServer is an SSH server with the SFTP subsystem, signing in user
// "backup" with the key pub or the password "pw".
func sftpServer(t *testing.T, pub ssh.PublicKey) (addr string, hostKey ssh.PublicKey) {
	t.Helper()
	_, hk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() == "backup" && string(p) == "pw" {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if m.User() == "backup" && bytes.Equal(k.Marshal(), pub.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSFTP(c, cfg)
		}
	}()
	return ln.Addr().String(), signer.PublicKey()
}

func serveSFTP(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, in, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range in {
				ok := r.Type == "subsystem" && len(r.Payload) > 4 && string(r.Payload[4:]) == "sftp"
				_ = r.Reply(ok, nil)
				if ok {
					if s, err := sftp.NewServer(ch); err == nil {
						_ = s.Serve()
					}
					_ = ch.Close()
				}
			}
		}()
	}
}

func TestSFTP(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	addr, hostKey := sftpServer(t, signer.PublicKey())
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	dir := filepath.Join(t.TempDir(), "nas", "bastionos")
	base := SFTPConfig{Host: host, Port: p, User: "backup", Dir: dir}
	ctx := context.Background()

	fp, err := HostKeyFingerprint(ctx, base)
	if err != nil || fp != ssh.FingerprintSHA256(hostKey) {
		t.Fatalf("fingerprint %q %v", fp, err)
	}

	// Not pinned, or pinned to another key: refused before signing in.
	c := base
	c.Key = string(pem.EncodeToMemory(block))
	if _, err := dialSFTP(ctx, c); err == nil {
		t.Fatal("a server without a pinned key was accepted")
	}
	c.HostKey = "SHA256:" + strings.Repeat("A", 43)
	if _, err := dialSFTP(ctx, c); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a server with another key: %v", err)
	}

	c.HostKey = fp
	tg, err := dialSFTP(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, tg, 3<<20)
	_ = tg.Close()
	// Nothing left behind: no temporary copy, no probe.
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("left on the server: %v", left)
	}

	// A password, and a wrong one.
	c.Key, c.Password = "", "pw"
	tg, err = dialSFTP(ctx, c)
	if err != nil {
		t.Fatalf("password: %v", err)
	}
	_ = tg.Close()
	c.Password = "wrong"
	if _, err := dialSFTP(ctx, c); err == nil {
		t.Fatal("a wrong password was accepted")
	}
}
