// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Account push (ADR-0086, docs/features/PASSWORD-ROTATION.md §10).
//
// A pushed rotation's grant is for a privileged account of the asset: the
// gateway signs in as it, with its secret, and sets the secret of another
// account, the one the rotation is for, as administrator (root itself, or
// sudo: without a password when sudoers allows it, else with the
// privileged account's password on standard input). It creates that
// account first when asked and it does not exist. A password is set with
// chpasswd; a key is added to the account's authorized_keys, edited as
// that account through su, as a key rotation edits its own. The gateway
// then signs in as the account with its new secret, through the same way
// and against the host keys just seen. No secret is ever on a command
// line, and nothing the target prints reaches the browser.

// Account push reasons: codes, not credentials.
const (
	reasonPushUsername   = "push_username_invalid"
	reasonPushSudo       = "sudo_refused"
	reasonPushMissing    = "account_missing"
	reasonPushNotCreated = "account_not_created"
	reasonPushFailed     = "push_failed"
	reasonPushLost       = "push_connection_lost"
	reasonPushUnverified = "push_not_verified"
	// reasonPushSudoers: a service account's sudo could not be granted
	// (ADR-0153); its secret was not set.
	reasonPushSudoers = "sudoers_not_written"
)

// pushUsername is what a pushed account's name may be: what useradd takes
// by default, so that it is never quoted on a command line.
var pushUsername = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// The push scripts, run by sh. ensureScript makes sure the account $1
// exists: exit 10 when it does not and $2 is keep; otherwise it is
// created (useradd, or BusyBox adduser), exit 11 when that fails. A key
// account it creates gets no password but is not locked ("*"), as sshd
// refuses a locked account's keys without PAM.
const (
	ensureScript = `id -u "$1" >/dev/null 2>&1 && exit 0; [ "$2" = keep ] && exit 10; ` +
		`if command -v useradd >/dev/null 2>&1; then useradd -m "$1" || exit 11; else adduser -D "$1" || exit 11; fi; ` +
		`[ "$2" = create-key ] || exit 0; printf "%s:*\n" "$1" | chpasswd -e || exit 12`
	// sudoersScript grants the service account $1 sudo without a
	// password (ADR-0153), in /etc/sudoers.d/bastionos-$1: written to a
	// temporary file sudo ignores (its name has a dot), checked by visudo
	// when there is one, then moved in place. Exit 20 without
	// /etc/sudoers.d, 21 when it could not be written or was refused.
	// Setting any account's password is root's power already: anything
	// narrower would not hold.
	sudoersScript = `[ -d /etc/sudoers.d ] || exit 20; t=$(mktemp /etc/sudoers.d/.bastionos.XXXXXX) || exit 21; ` +
		`if printf "%s ALL=(ALL) NOPASSWD: ALL\n" "$1" > "$t" && chmod 0440 "$t" && ` +
		`{ ! command -v visudo >/dev/null 2>&1 || visudo -cf "$t" >/dev/null; } && mv -f "$t" "/etc/sudoers.d/bastionos-$1"; ` +
		`then exit 0; fi; rm -f "$t"; exit 21`
	// keyDirScript, run as the account, makes its authorized_keys exist.
	keyDirScript = `umask 077; mkdir -p "$HOME/.ssh" && [ ! -L "$HOME/.ssh/authorized_keys" ] && touch "$HOME/.ssh/authorized_keys"`
)

// rotatePush sets the new secret of g.Rotation.Push through g's account.
func (s *Server) rotatePush(rctx context.Context, g Grant, log *slog.Logger, ready func()) (outcome, reason string, unreachable error) {
	p := g.Rotation.Push
	windows := g.Rotation.Method == rotationMethodWindows
	valid := pushUsername.MatchString(p.Username) && rotatable(p.CredentialType)
	if windows {
		// A local account, and a password: keys on Windows are not
		// rotated (ADR-0139).
		valid = winUsername.MatchString(p.Username) && p.CredentialType == "password"
	}
	// Windows names ignore case; Unix names do not.
	if !valid || p.Username == g.Username || (windows && strings.EqualFold(p.Username, g.Username)) {
		return rotationFailed, reasonPushUsername, nil
	}
	// The privileged account's credential unwraps once: its password is
	// kept for sudo -S; empty for a key.
	var auth []ssh.AuthMethod
	var adminPassword string
	var err error
	if g.CredentialType == "password" {
		if adminPassword, err = s.unwrapPassword(rctx, g.Credential, credentialPath(g)); err == nil {
			auth = passwordAuth(adminPassword)
		}
	} else {
		auth, err = s.authMethods(rctx, g.CredentialType, g.Credential, credentialPath(g), g.SSHCertificate, g.Username)
	}
	if err != nil {
		log.Warn("push: privileged credential unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	newPath := secretPath(g.OrgID, p.AccountID, "")
	var nextPassword string
	var nextKey ssh.Signer
	if p.CredentialType == credentialSSHKey {
		nextKey, err = s.unwrapSigner(rctx, g.Rotation.NewPassword, newPath)
	} else {
		nextPassword, err = s.unwrapPassword(rctx, g.Rotation.NewPassword, newPath)
	}
	if err != nil {
		log.Warn("push: new secret unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	jauth, err := s.jumpAuth(rctx, g)
	if err != nil {
		log.Warn("push: jump host credential unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	var seen hostKeys
	t, err := s.connectWith(rctx, g, auth, jauth, &seen)
	if err != nil {
		log.Warn("push: ssh target connection failed", "error", err.Error())
		return rotationFailed, "", err
	}
	defer func() { _ = t.Close() }()
	if err := s.CP.Start(rctx, g); err != nil {
		log.Warn("push: connection start refused", "error", err.Error())
		return rotationFailed, "control_plane_refused", nil
	}
	ready()
	if windows {
		check := verifyGrant(g, seen)
		check.Username = p.Username
		outcome, reason := s.pushWindows(rctx, t.Client, check, nextPassword, p.Create, jauth, log)
		return outcome, reason, nil
	}

	sh, ok := adminShell(rctx, t.Client, g.Username, adminPassword)
	if !ok {
		return rotationFailed, reasonPushSudo, nil
	}
	sh.user = p.Username
	mode := "keep"
	if p.Create {
		mode = "create"
		if p.CredentialType == credentialSSHKey {
			mode = "create-key"
		}
	}
	err = runKeyCommand(rctx, t.Client, sh.admin+`sh -c '`+ensureScript+`' sh `+p.Username+` `+mode, sh.input(nil), io.Discard)
	var exit *ssh.ExitError
	switch {
	case errors.As(err, &exit) && exit.ExitStatus() == 10:
		return rotationFailed, reasonPushMissing, nil
	case errors.As(err, &exit) && exit.ExitStatus() == 11:
		return rotationFailed, reasonPushNotCreated, nil
	case errors.As(err, &exit) && exit.ExitStatus() == 12:
		log.Warn("push: the created account was not unlocked for keys")
	case err != nil:
		log.Warn("push: the account was not checked", "error", err.Error())
		return rotationFailed, reasonPushFailed, nil
	}

	if p.ServiceAccount {
		// Before its secret: a service account that signs in must be able
		// to push (ADR-0153).
		if err := runKeyCommand(rctx, t.Client, sh.admin+`sh -c '`+sudoersScript+`' sh `+p.Username, sh.input(nil), io.Discard); err != nil {
			log.Warn("push: the service account was not granted sudo", "error", err.Error())
			return rotationFailed, reasonPushSudoers, nil
		}
	}

	check := verifyGrant(g, seen)
	check.Username = p.Username
	if nextKey != nil {
		return s.pushKey(rctx, t.Client, sh, check, nextKey, jauth, log)
	}
	line := []byte(p.Username + ":" + nextPassword + "\n")
	err = runKeyCommand(rctx, t.Client, sh.admin+"chpasswd", sh.input(bytes.NewReader(line)), io.Discard)
	lost := false
	switch {
	case errors.As(err, &exit):
		log.Warn("push: chpasswd failed", "status", exit.ExitStatus())
		return rotationFailed, reasonPushFailed, nil
	case err != nil:
		// Cut short: the target may or may not have taken it. Signing in
		// settles it.
		lost = true
	}
	vt, verr := s.connectWith(rctx, check, passwordAuth(nextPassword), jauth, nil)
	if verr == nil {
		_ = vt.Close()
		return rotationSucceeded, "", nil
	}
	log.Warn("push: the new password did not sign in", "error", verr.Error())
	if lost {
		return rotationUncertain, reasonPushLost, nil
	}
	// chpasswd took it: the account holds the new password, though it
	// does not sign in here (password sign-in refused, a policy).
	return rotationSucceeded, reasonPushUnverified, nil
}

// adminShell finds how the account signed in on c runs commands as
// administrator: root itself, sudo without a password, or sudo with
// password on standard input (checked first, so that sudo never takes
// what is meant for the command). ok is false when none works.
func adminShell(ctx context.Context, c *ssh.Client, username, password string) (keyShell, bool) {
	if username == "root" {
		return keyShell{}, true
	}
	if runKeyCommand(ctx, c, "sudo -n true", nil, io.Discard) == nil {
		return keyShell{admin: "sudo -n "}, true
	}
	if password == "" || strings.ContainsAny(password, "\r\n") {
		return keyShell{}, false
	}
	sh := keyShell{admin: "sudo -k -S -p '' ", password: []byte(password + "\n")}
	if runKeyCommand(ctx, c, sh.admin+"true", sh.input(nil), io.Discard) != nil {
		return keyShell{}, false
	}
	return sh, true
}

// pushKey adds next to the authorized_keys of the account sh runs as,
// checks that it signs in (check), then removes the other keys the
// gateway wrote there before.
func (s *Server) pushKey(ctx context.Context, c *ssh.Client, sh keyShell, check Grant, next ssh.Signer, jauth []ssh.AuthMethod,
	log *slog.Logger) (outcome, reason string, unreachable error) {
	if err := runKeyCommand(ctx, c, sh.command(keyDirScript), sh.input(nil), io.Discard); err != nil {
		log.Warn("push: authorized_keys not made", "error", err.Error())
		return rotationFailed, reasonKeyAddFailed, nil
	}
	err := editAuthorizedKeys(ctx, c, sh, func(file []byte) ([]byte, error) {
		return appendKey(file, next.PublicKey()), nil
	})
	switch {
	case errors.Is(err, errKeysUnreadable):
		log.Warn("push: authorized_keys not read", "error", err.Error())
		return rotationFailed, reasonKeysUnreadable, nil
	case err != nil:
		log.Warn("push: authorized_keys not written", "error", err.Error())
		return rotationFailed, reasonKeyAddFailed, nil
	}
	vt, err := s.connectWith(ctx, check, []ssh.AuthMethod{ssh.PublicKeys(next)}, jauth, nil)
	if err != nil {
		log.Warn("push: the new key did not sign in", "error", err.Error())
		failure := reasonKeyRefused
		if !isAuthFailure(err) {
			failure = reasonVerifyUnreachable
		}
		if rerr := removeKey(ctx, c, sh, next.PublicKey()); rerr != nil {
			log.Warn("push: the new key's lines were not removed", "error", rerr.Error())
		}
		return rotationFailed, failure, nil
	}
	_ = vt.Close()
	err = editAuthorizedKeys(ctx, c, sh, func(file []byte) ([]byte, error) {
		kept, removed := dropManagedKeys(file, next.PublicKey())
		if !removed {
			return nil, nil
		}
		return kept, nil
	})
	if err != nil {
		log.Warn("push: earlier keys were not removed", "error", err.Error())
		return rotationSucceeded, reasonOldKeyKept, nil
	}
	return rotationSucceeded, "", nil
}

// appendKey returns file with a line for key after it, nil (nothing to
// write) when a line without options already holds it.
func appendKey(file []byte, key ssh.PublicKey) []byte {
	want := key.Marshal()
	for line := range bytes.SplitSeq(file, []byte("\n")) {
		if k, options, ok := authorizedLine(line); ok && len(options) == 0 && bytes.Equal(k.Marshal(), want) {
			return nil
		}
	}
	out := bytes.Clone(file)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))+" "+keyComment+"\n"...)
	return out
}

// dropManagedKeys returns file without the lines the gateway wrote (their
// comment is keyComment) for another key than keep, every other line as
// it was; removed is false when there was none.
func dropManagedKeys(file []byte, keep ssh.PublicKey) (kept []byte, removed bool) {
	want := keep.Marshal()
	lines := bytes.Split(file, []byte("\n"))
	out := make([][]byte, 0, len(lines))
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 && trimmed[0] != '#' {
			k, comment, _, rest, err := ssh.ParseAuthorizedKey(trimmed)
			if err == nil && len(bytes.TrimSpace(rest)) == 0 && comment == keyComment && !bytes.Equal(k.Marshal(), want) {
				removed = true
				continue
			}
		}
		out = append(out, line)
	}
	// Never nil: an empty file is still something to write.
	return append([]byte{}, bytes.Join(out, []byte("\n"))...), removed
}
