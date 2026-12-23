// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH key rotation (ADR-0085, docs/features/PASSWORD-ROTATION.md).
//
// A key account's rotation carries a new Ed25519 key beside the current
// one. The gateway signs in with the current key and reads the account's
// ~/.ssh/authorized_keys. Each line of the current key gets a twin for
// the new key, with the same options (from=, command=, restrict...), and
// the file is replaced atomically. The gateway then signs in with the new
// key, through the same way and against the host keys just seen. Only
// once the new key signs in are the current key's lines removed, over
// that new connection. So the account is never left without a key that
// signs in: a rotation that cannot verify the new key removes its lines
// again and fails, the current key untouched; one that cannot remove the
// current key succeeds, saying so.

// credentialSSHKey is the credential type of key accounts.
const credentialSSHKey = "ssh_key"

// rotatable reports whether the gateway rotates credentials of typ.
func rotatable(typ string) bool { return typ == "password" || typ == credentialSSHKey }

// mayRotate reports whether the gateway makes the rotation of g. An account
// that signs in with a certificate has no secret of its own to change, but
// it may set another account's (a service account, ADR-0153).
func mayRotate(g Grant) bool {
	return g.Rotation != nil && (rotatable(g.CredentialType) || g.Rotation.Push != nil && g.CredentialType == credentialCertificate)
}

// Limits of a key rotation.
const (
	maxAuthorizedKeys = 256 << 10
	keyCommandTimeout = 30 * time.Second
)

// keyComment ends the lines the gateway writes.
const keyComment = "bastionos"

// Key rotation reasons: codes, not credentials.
const (
	reasonKeysUnreadable = "authorized_keys_unreadable"
	reasonKeyNotListed   = "current_key_not_listed"
	reasonKeyAddFailed   = "new_key_not_added"
	reasonKeyRefused     = "new_key_refused"
	reasonOldKeyKept     = "old_key_not_removed"
)

// The scripts, run by sh whatever the account's shell. Neither holds a
// key: the file's new content comes on standard input, and the write
// checks its size before it replaces the file, so a write cut short
// leaves the file as it was.
const (
	readKeysScript = `cat -- "$HOME/.ssh/authorized_keys"`
	// The first %d is the size of the content; the other two, the POSIX
	// cksum of the file as it was read: a file changed meanwhile is kept
	// as it is (exit 6), and the edit made again from what it now holds.
	writeKeysScript = `umask 077; f="$HOME/.ssh/authorized_keys"; [ -L "$f" ] && exit 3; ` +
		`t=$(mktemp "$f.XXXXXX") || exit 4; ` +
		`if cat > "$t" && [ "$(wc -c < "$t")" -eq %d ]; then set -- $(cksum < "$f"); ` +
		`if [ "$1 $2" = "%d %d" ]; then mv -f -- "$t" "$f" && exit 0; fi; rm -f -- "$t"; exit 6; fi; rm -f -- "$t"; exit 5`
	readKeysCommand = `sh -c '` + readKeysScript + `'`
)

// keyShell is how a script runs as the account whose authorized_keys is
// edited: the account signed in (the zero value), or, for a push
// (ADR-0086), another account through su, as administrator.
type keyShell struct {
	// user is the account the script runs as; "" for the one signed in.
	user string
	// admin is what makes the command run as administrator ("", "sudo -n
	// ", "sudo -k -S -p '' "), and password the line sudo -S reads first.
	admin    string
	password []byte
}

func (k keyShell) command(script string) string {
	if k.user == "" {
		return `sh -c '` + script + `'`
	}
	return k.admin + `su -s /bin/sh -c '` + script + `' ` + k.user
}

// input is what the command reads: sudo's password first, if any.
func (k keyShell) input(r io.Reader) io.Reader {
	if len(k.password) == 0 {
		return r
	}
	if r == nil {
		return bytes.NewReader(k.password)
	}
	return io.MultiReader(bytes.NewReader(k.password), r)
}

// rotateKey replaces the key of g on its target, as rotate does for a
// password.
func (s *Server) rotateKey(rctx context.Context, g Grant, log *slog.Logger, ready func()) (outcome, reason string, unreachable error) {
	current, err := s.unwrapSigner(rctx, g.Credential, credentialPath(g))
	if err != nil {
		log.Warn("rotation: current key unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	next, err := s.unwrapSigner(rctx, g.Rotation.NewPassword, secretPath(g.OrgID, g.AccountID, ""))
	if err != nil {
		log.Warn("rotation: new key unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	jauth, err := s.jumpAuth(rctx, g)
	if err != nil {
		log.Warn("rotation: jump host credential unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	var seen hostKeys
	t, err := s.connectWith(rctx, g, []ssh.AuthMethod{ssh.PublicKeys(current)}, jauth, &seen)
	if err != nil {
		log.Warn("rotation: ssh target connection failed", "error", err.Error())
		return rotationFailed, "", err
	}
	defer func() { _ = t.Close() }()
	if err := s.CP.Start(rctx, g); err != nil {
		log.Warn("rotation: connection start refused", "error", err.Error())
		return rotationFailed, "control_plane_refused", nil
	}
	ready()

	err = editAuthorizedKeys(rctx, t.Client, keyShell{}, func(file []byte) ([]byte, error) {
		added, ok := addKey(file, current.PublicKey(), next.PublicKey())
		if !ok {
			return nil, errKeyNotListed
		}
		return added, nil
	})
	switch {
	case errors.Is(err, errKeysUnreadable):
		log.Warn("rotation: authorized_keys not read", "error", err.Error())
		return rotationFailed, reasonKeysUnreadable, nil
	case errors.Is(err, errKeyNotListed):
		return rotationFailed, reasonKeyNotListed, nil
	case err != nil:
		// Replaced whole or not at all: the current key signs in either
		// way, and the new one is destroyed with the rotation.
		log.Warn("rotation: authorized_keys not written", "error", err.Error())
		return rotationFailed, reasonKeyAddFailed, nil
	}

	vt, err := s.connectWith(rctx, verifyGrant(g, seen), []ssh.AuthMethod{ssh.PublicKeys(next)}, jauth, nil)
	if err != nil {
		log.Warn("rotation: the new key did not sign in", "error", err.Error())
		failure := reasonKeyRefused
		if !isAuthFailure(err) {
			failure = reasonVerifyUnreachable
		}
		// The current key still signs in: the new key's lines go.
		if rerr := removeKey(rctx, t.Client, keyShell{}, next.PublicKey()); rerr != nil {
			log.Warn("rotation: the new key's lines were not removed", "error", rerr.Error())
		}
		return rotationFailed, failure, nil
	}
	defer func() { _ = vt.Close() }()
	if err := removeKey(rctx, vt.Client, keyShell{}, current.PublicKey()); err != nil {
		log.Warn("rotation: the current key's lines were not removed", "error", err.Error())
		return rotationSucceeded, reasonOldKeyKept, nil
	}
	return rotationSucceeded, "", nil
}

// removeKey removes the lines of key from the authorized_keys of c.
func removeKey(ctx context.Context, c *ssh.Client, sh keyShell, key ssh.PublicKey) error {
	return editAuthorizedKeys(ctx, c, sh, func(file []byte) ([]byte, error) {
		kept, removed := dropKey(file, key)
		if !removed {
			return nil, nil
		}
		return kept, nil
	})
}

var (
	errKeysUnreadable = errors.New("authorized_keys not read")
	errKeyNotListed   = errors.New("the current key is not in authorized_keys")
	errKeysChanged    = errors.New("authorized_keys changed while it was edited")
)

// keyEditAttempts bounds the edits made again after the file changed.
const keyEditAttempts = 3

// editAuthorizedKeys reads the authorized_keys of c, has edit change it
// (nil: nothing to write) and writes it back unless it changed meanwhile,
// in which case the edit is made again from what it now holds.
func editAuthorizedKeys(ctx context.Context, c *ssh.Client, sh keyShell, edit func([]byte) ([]byte, error)) error {
	for range keyEditAttempts {
		file, err := readAuthorizedKeys(ctx, c, sh)
		if err != nil {
			return fmt.Errorf("%w: %w", errKeysUnreadable, err)
		}
		out, err := edit(file)
		if err != nil || out == nil {
			return err
		}
		if err := writeAuthorizedKeys(ctx, c, sh, file, out); !errors.Is(err, errKeysChanged) {
			return err
		}
	}
	return errKeysChanged
}

// readAuthorizedKeys reads the authorized_keys of the account sh runs as.
func readAuthorizedKeys(ctx context.Context, c *ssh.Client, sh keyShell) ([]byte, error) {
	var out limitedBuffer
	out.max = maxAuthorizedKeys
	if err := runKeyCommand(ctx, c, sh.command(readKeysScript), sh.input(nil), &out); err != nil {
		return nil, err
	}
	if out.over {
		return nil, errors.New("authorized_keys too large")
	}
	return out.Bytes(), nil
}

// writeAuthorizedKeys replaces the authorized_keys of the account sh runs
// as with content, atomically, if it still holds was.
func writeAuthorizedKeys(ctx context.Context, c *ssh.Client, sh keyShell, was, content []byte) error {
	err := runKeyCommand(ctx, c, sh.command(fmt.Sprintf(writeKeysScript, len(content), posixCksum(was), len(was))),
		sh.input(bytes.NewReader(content)), io.Discard)
	var exit *ssh.ExitError
	if errors.As(err, &exit) && exit.ExitStatus() == 6 {
		return errKeysChanged
	}
	return err
}

// cksumTable is the CRC-32 table of POSIX cksum (polynomial 0x04C11DB7,
// most significant bit first).
var cksumTable = func() (t [256]uint32) {
	for i := range t {
		c := uint32(i) << 24 // #nosec G115 -- below 256
		for range 8 {
			if c&0x80000000 != 0 {
				c = c<<1 ^ 0x04C11DB7
			} else {
				c <<= 1
			}
		}
		t[i] = c
	}
	return t
}()

// posixCksum is the checksum POSIX cksum prints for b.
func posixCksum(b []byte) uint32 {
	var crc uint32
	add := func(c byte) { crc = crc<<8 ^ cksumTable[byte(crc>>24)^c] }
	for _, c := range b {
		add(c)
	}
	for n := len(b); n > 0; n >>= 8 {
		add(byte(n)) // #nosec G115 -- its low byte
	}
	return ^crc
}

func runKeyCommand(ctx context.Context, c *ssh.Client, command string, stdin io.Reader, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, keyCommandTimeout)
	defer cancel()
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stop()
	sess.Stdin, sess.Stdout, sess.Stderr = stdin, stdout, io.Discard
	if err := sess.Run(command); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

// limitedBuffer keeps at most max bytes and says when more came.
type limitedBuffer struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// authorizedLine parses one line of authorized_keys: its key and options,
// ok false for a comment, an empty line or a line it cannot read.
func authorizedLine(line []byte) (key ssh.PublicKey, options []string, ok bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] == '#' {
		return nil, nil, false
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(trimmed)
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, false
	}
	return key, options, true
}

// addKey returns file with, after it, a line for next with the options of
// each line of current. ok is false when no line holds current.
func addKey(file []byte, current, next ssh.PublicKey) ([]byte, bool) {
	want := current.Marshal()
	nextLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(next)))
	var added []string
	seen := map[string]bool{}
	for line := range bytes.SplitSeq(file, []byte("\n")) {
		key, options, ok := authorizedLine(line)
		if !ok || !bytes.Equal(key.Marshal(), want) {
			continue
		}
		l := nextLine + " " + keyComment
		if len(options) > 0 {
			l = strings.Join(options, ",") + " " + l
		}
		if !seen[l] {
			seen[l] = true
			added = append(added, l)
		}
	}
	if len(added) == 0 {
		return nil, false
	}
	out := bytes.Clone(file)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	for _, l := range added {
		out = append(out, l...)
		out = append(out, '\n')
	}
	return out, true
}

// dropKey returns file without the lines of key, every other line as it
// was; removed is false when none held it.
func dropKey(file []byte, key ssh.PublicKey) (kept []byte, removed bool) {
	want := key.Marshal()
	lines := bytes.Split(file, []byte("\n"))
	out := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if k, _, ok := authorizedLine(line); ok && bytes.Equal(k.Marshal(), want) {
			removed = true
			continue
		}
		out = append(out, line)
	}
	// Never nil: an empty file is still something to write.
	return append([]byte{}, bytes.Join(out, []byte("\n"))...), removed
}
