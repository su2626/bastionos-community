// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package backuptarget

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"golang.org/x/crypto/ssh"
)

// SFTPConfig is a directory on an SFTP server (a NAS, another server). The
// server's host key is pinned by its SHA-256 fingerprint: read once with
// "bastionos backup target sftp" and confirmed by the operator, then a
// server that shows another key is refused.
type SFTPConfig struct {
	Host     string
	Port     int
	User     string
	Dir      string // remote directory, created if missing
	HostKey  string // SHA256:... fingerprint of the server's host key
	Key      string // a private key without passphrase (PEM or OpenSSH), or
	Password string // a password, when the server takes no key
}

var (
	hostRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[?[0-9A-Fa-f:.]+\]?)$`)
	userRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	fpRE   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

func loadSFTP(l *config.Loader) SFTPConfig {
	c := SFTPConfig{
		Host:     l.String("BACKUP_SFTP_HOST", ""),
		Port:     l.Int("BACKUP_SFTP_PORT", 22),
		User:     l.String("BACKUP_SFTP_USER", ""),
		Dir:      l.String("BACKUP_SFTP_DIR", "bastionos-backups"),
		HostKey:  l.String("BACKUP_SFTP_HOST_KEY", ""),
		Key:      l.Secret("BACKUP_SFTP_KEY"),
		Password: l.Secret("BACKUP_SFTP_PASSWORD"),
	}
	if err := c.validate(true); err != nil {
		l.Fail("%v", err)
	}
	return c
}

// validate checks the configuration; the host key may be missing only to
// read it (HostKeyFingerprint).
func (c SFTPConfig) validate(pinned bool) error {
	var errs []error
	if !hostRE.MatchString(c.Host) {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_HOST: a host name or an IP address"))
	}
	if c.Port < 1 || c.Port > 65535 {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_PORT: 1 to 65535"))
	}
	if !userRE.MatchString(c.User) {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_USER: the account on the server"))
	}
	if c.Dir == "" || strings.ContainsAny(c.Dir, "\x00\n\r") || strings.Contains("/"+c.Dir+"/", "/../") {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_DIR: a directory without '..'"))
	}
	if pinned && !fpRE.MatchString(c.HostKey) {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_HOST_KEY: the server's key fingerprint (SHA256:...), confirmed with bastionos backup target sftp"))
	}
	if c.Key == "" && c.Password == "" {
		errs = append(errs, errors.New("BASTION_BACKUP_SFTP_KEY_FILE or BASTION_BACKUP_SFTP_PASSWORD_FILE: how to sign in"))
	}
	return errors.Join(errs...)
}

func (c SFTPConfig) addr() string {
	return net.JoinHostPort(strings.Trim(c.Host, "[]"), strconv.Itoa(c.Port))
}

func (c SFTPConfig) auth() ([]ssh.AuthMethod, error) {
	var m []ssh.AuthMethod
	if c.Key != "" {
		s, err := ssh.ParsePrivateKey([]byte(c.Key))
		if err != nil {
			return nil, errors.New("the private key cannot be read (a key without passphrase, PEM or OpenSSH, is needed)")
		}
		m = append(m, ssh.PublicKeys(s))
	}
	if c.Password != "" {
		pw := c.Password
		m = append(m, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			a := make([]string, len(qs))
			for i := range a {
				a[i] = pw
			}
			return a, nil
		}))
	}
	return m, nil
}

func dial(ctx context.Context, c SFTPConfig, hostKey ssh.HostKeyCallback, auth []ssh.AuthMethod) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{User: c.User, Auth: auth, HostKeyCallback: hostKey, Timeout: 15 * time.Second}
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", c.addr())
	if err != nil {
		return nil, err
	}
	// The handshake must not hang on a server that never answers.
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(conn, c.addr(), cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

// HostKeyFingerprint connects to the server without checking its key and
// returns the key's SHA-256 fingerprint, for the operator to confirm. It
// does not sign in.
func HostKeyFingerprint(ctx context.Context, c SFTPConfig) (string, error) {
	if !hostRE.MatchString(c.Host) || c.Port < 1 || c.Port > 65535 {
		return "", errors.New("host and port")
	}
	var fp string
	stop := errors.New("host key read")
	_, err := dial(ctx, c, func(_ string, _ net.Addr, k ssh.PublicKey) error {
		fp = ssh.FingerprintSHA256(k)
		return stop
	}, nil)
	if fp == "" {
		if err == nil {
			err = errors.New("no host key")
		}
		return "", err
	}
	return fp, nil
}

type sftpTarget struct {
	c   SFTPConfig
	ssh *ssh.Client
	fs  *sftp.Client
}

func dialSFTP(ctx context.Context, c SFTPConfig) (*sftpTarget, error) {
	if err := c.validate(true); err != nil {
		return nil, err
	}
	auth, err := c.auth()
	if err != nil {
		return nil, err
	}
	cl, err := dial(ctx, c, func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if got := ssh.FingerprintSHA256(k); got != c.HostKey {
			return fmt.Errorf("the server's key is %s, not the confirmed %s: refused (a changed server, or someone in between)", got, c.HostKey)
		}
		return nil
	}, auth)
	if err != nil {
		return nil, fmt.Errorf("sftp %s: %w", c.addr(), err)
	}
	s, err := sftp.NewClient(cl)
	if err != nil {
		_ = cl.Close()
		return nil, fmt.Errorf("sftp %s: %w", c.addr(), err)
	}
	if err := s.MkdirAll(c.Dir); err != nil {
		_ = s.Close()
		_ = cl.Close()
		return nil, fmt.Errorf("sftp: remote directory %s: %w", c.Dir, err)
	}
	return &sftpTarget{c: c, ssh: cl, fs: s}, nil
}

func (t *sftpTarget) path(name string) string { return path.Join(t.c.Dir, name) }

// Put writes under a temporary name, checks the size, then renames: an
// interrupted copy never looks like an archive.
func (t *sftpTarget) Put(_ context.Context, name string, r io.Reader, size int64) error {
	if err := ValidName(name); err != nil {
		return err
	}
	final := t.path(name)
	tmp := t.path(".part-" + name)
	out, err := t.fs.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
	if err != nil {
		return fmt.Errorf("sftp create: %w", err)
	}
	n, err := io.Copy(out, io.LimitReader(r, size))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("%d bytes of %d", n, size)
	}
	if err == nil {
		var st fs.FileInfo
		if st, err = t.fs.Stat(tmp); err == nil && st.Size() != size {
			err = fmt.Errorf("the server holds %d bytes of %d", st.Size(), size)
		}
	}
	if err != nil {
		_ = t.fs.Remove(tmp)
		return fmt.Errorf("sftp write: %w", err)
	}
	if err := t.fs.PosixRename(tmp, final); err != nil {
		// Servers without the posix-rename extension: rename refuses an
		// existing target.
		_ = t.fs.Remove(final)
		if err := t.fs.Rename(tmp, final); err != nil {
			_ = t.fs.Remove(tmp)
			return fmt.Errorf("sftp rename: %w", err)
		}
	}
	return nil
}

func (t *sftpTarget) List(_ context.Context) ([]Object, error) {
	entries, err := t.fs.ReadDir(t.c.Dir)
	if err != nil {
		return nil, fmt.Errorf("sftp list: %w", err)
	}
	var objs []Object
	for _, e := range entries {
		if !e.Mode().IsRegular() || ValidName(e.Name()) != nil || e.Name() == probeName {
			continue
		}
		objs = append(objs, Object{Name: e.Name(), Size: e.Size(), Modified: e.ModTime().UTC()})
	}
	return sortObjects(objs), nil
}

func (t *sftpTarget) Get(_ context.Context, name string, w io.Writer) error {
	if err := ValidName(name); err != nil {
		return err
	}
	in, err := t.fs.Open(t.path(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s: no such archive", name)
		}
		return fmt.Errorf("sftp open: %w", err)
	}
	defer func() { _ = in.Close() }()
	if _, err := io.Copy(w, in); err != nil {
		return fmt.Errorf("sftp read: %w", err)
	}
	return nil
}

func (t *sftpTarget) Delete(_ context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if err := t.fs.Remove(t.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("sftp remove: %w", err)
	}
	return nil
}

func (t *sftpTarget) Check(ctx context.Context) error { return check(ctx, t) }

func (t *sftpTarget) Close() error {
	err := t.fs.Close()
	if cerr := t.ssh.Close(); err == nil {
		err = cerr
	}
	return err
}
