// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// Password rotation (ADR-0070, docs/features/PASSWORD-ROTATION.md).
//
// A ticket of mode rotate carries, beside the account's current password,
// the new one at the account's own secret path. The gateway signs in with
// the current password, runs passwd in a terminal and answers its prompts
// (the current password, then the new one twice), then signs in again
// with the new password to check that the target took it. It reports
// succeeded, failed (the target kept the current password) or uncertain
// (it may hold either). The browser sees progress only: no terminal, no
// input, nothing the target prints. Nothing is recorded: there is nothing
// a person typed, and passwd prints no password.

// Rotation methods the control plane names (ADR-0139): "" and passwd are
// passwd and authorized_keys.
const rotationMethodWindows = "windows"

// RotationReporter reports what became of a rotation (the control plane's
// /connections/{id}/rotation).
type RotationReporter interface {
	Rotation(ctx context.Context, g Grant, outcome, reason string) error
}

// Rotation outcomes.
const (
	rotationSucceeded = "succeeded"
	rotationFailed    = "failed"
	rotationUncertain = "uncertain"
)

// Limits of a rotation.
const (
	rotationTimeout   = 2 * time.Minute
	passwdTimeout     = 60 * time.Second
	maxPasswdAnswers  = 4
	maxPasswdOutput   = 64 << 10
	rotationReportTry = 4
)

// passwdCommand runs passwd with English prompts, whatever the account's
// locale.
const passwdCommand = "env LC_ALL=C LANG=C passwd" //nolint:gosec // a command, not a credential

// Rotation reasons (recorded on the rotation and the connection): codes,
// not credentials.
//
//nolint:gosec // G101 matches the word passwd in these names
const (
	reasonRotationCredential = "credential_unavailable"
	reasonPasswdRefused      = "passwd_refused"
	reasonPasswdFailed       = "passwd_failed"
	reasonPasswdPrompts      = "passwd_unexpected_prompts"
	reasonPasswdTimeout      = "passwd_timeout"
	reasonPasswdLost         = "passwd_connection_lost"
	reasonVerifyRefused      = "new_password_refused"
	reasonVerifyUnreachable  = "verify_unreachable"
	// Shown to the browser only: the target took the new password, but the
	// control plane did not acknowledge it (its sweep records the rotation
	// as uncertain).
	reasonNotReported = "not_reported"
)

// reportRotation reports the outcome of g's rotation, trying again a few
// times when the control plane does not answer.
func reportRotation(reporter RotationReporter, g Grant, outcome, reason string, log *slog.Logger) error {
	var err error
	for i := range rotationReportTry {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = reporter.Rotation(cctx, g, outcome, reason)
		cancel()
		if err == nil || Code(err) != "" {
			break
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
	if err != nil {
		// The control plane records it as uncertain when nobody reports.
		log.Error("rotation outcome not reported", "outcome", outcome, "reason", reason, "error", err.Error())
	}
	return err
}

// webRotate makes the rotation of g, reports it and tells the browser.
func (s *Server) webRotate(ctx context.Context, ws *websocket.Conn, g Grant, log *slog.Logger) {
	reporter, ok := s.CP.(RotationReporter)
	if !ok || g.Rotation == nil || !rotatable(g.CredentialType) {
		s.end(g, true, "control_plane_refused")
		refuseWeb(ws, "UNAVAILABLE", msgUnavailable)
		return
	}
	// The rotation goes on when the browser leaves: it must be reported.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotationTimeout)
	defer cancel()
	report := func(outcome, reason string) error { return reportRotation(reporter, g, outcome, reason, log) }
	tell := func(outcome, reason string) {
		wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sendControl(wctx, ws, webMessage{Type: "rotation", Outcome: outcome, Reason: reason})
	}
	finish := func(outcome, reason string) {
		if err := report(outcome, reason); err != nil && outcome == rotationSucceeded {
			// Not success until the control plane has the new password in
			// use: the browser is told it is uncertain, as the sweep will
			// record it.
			outcome, reason = rotationUncertain, reasonNotReported
		}
		s.end(g, outcome != rotationSucceeded, "rotation_"+outcome)
		tell(outcome, reason)
		wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sendControl(wctx, ws, webMessage{Type: "exit", Reason: "rotation_" + outcome})
		_ = ws.Close(websocket.StatusNormalClosure, "rotation_"+outcome)
		log.Info("rotation ended", "outcome", outcome, "reason", reason)
	}

	account := g.Username
	if g.Rotation.Push != nil {
		account = g.Rotation.Push.Username
	}
	outcome, reason, cerr := s.rotate(rctx, g, log, func() {
		if err := sendControl(rctx, ws, webMessage{Type: "ready", Mode: "rotate", Asset: g.AssetName, Account: account, Connection: g.ID}); err != nil {
			log.Info("rotation: the browser left; the rotation goes on")
		}
	})
	if cerr != nil {
		reason, code, msg := connectFailure(cerr)
		_ = report(rotationFailed, reason)
		s.end(g, true, reason)
		refuseWeb(ws, code, msg)
		return
	}
	finish(outcome, reason)
}

// rotate changes the password of g on its target and checks it: the
// outcome and its reason. ready is called once the target is reached and
// the connection started. A target that cannot be reached returns its
// error (nothing changed; the rotation failed).
func (s *Server) rotate(rctx context.Context, g Grant, log *slog.Logger, ready func()) (outcome, reason string, unreachable error) {
	if g.Rotation.Push != nil {
		return s.rotatePush(rctx, g, log, ready)
	}
	if g.Rotation.Method == rotationMethodWindows {
		return s.rotateWindows(rctx, g, log, ready)
	}
	if g.CredentialType == credentialSSHKey {
		return s.rotateKey(rctx, g, log, ready)
	}
	current, err := s.unwrapPassword(rctx, g.Credential, credentialPath(g))
	if err != nil {
		log.Warn("rotation: current password unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	next, err := s.unwrapPassword(rctx, g.Rotation.NewPassword, secretPath(g.OrgID, g.AccountID, ""))
	if err != nil {
		log.Warn("rotation: new password unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	jauth, err := s.jumpAuth(rctx, g)
	if err != nil {
		log.Warn("rotation: jump host credential unavailable", "error", err.Error())
		return rotationFailed, reasonRotationCredential, nil
	}
	var seen hostKeys
	t, err := s.connectWith(rctx, g, passwordAuth(current), jauth, &seen)
	if err != nil {
		log.Warn("rotation: ssh target connection failed", "error", err.Error())
		return rotationFailed, "", err
	}
	if err := s.CP.Start(rctx, g); err != nil {
		_ = t.Close()
		log.Warn("rotation: connection start refused", "error", err.Error())
		return rotationFailed, "control_plane_refused", nil
	}
	ready()
	changed, reason := runPasswd(rctx, t.Client, current, next)
	_ = t.Close()
	if changed == passwdUnchanged {
		return rotationFailed, reason, nil
	}
	// The target said it changed the password, or may have: sign in with
	// the new one, through the same way and against the host keys just
	// seen. Which password works settles it.
	check := verifyGrant(g, seen)
	vt, err := s.connectWith(rctx, check, passwordAuth(next), jauth, nil)
	if err == nil {
		_ = vt.Close()
		return rotationSucceeded, "", nil
	}
	log.Warn("rotation: the new password did not sign in", "error", err.Error())
	if !isAuthFailure(err) {
		if changed == passwdUnknown {
			return rotationUncertain, reason, nil
		}
		return rotationUncertain, reasonVerifyUnreachable, nil
	}
	failure := reasonVerifyRefused
	if changed == passwdUnknown {
		failure = reason
	}
	// Refused: if the current password still signs in, the target kept it.
	if ot, oerr := s.connectWith(rctx, check, passwordAuth(current), jauth, nil); oerr == nil {
		_ = ot.Close()
		return rotationFailed, failure, nil
	}
	return rotationUncertain, failure, nil
}

// jumpAuth unwraps the credential of g's jump host, once: a rotation
// signs in on it several times. Nil without a jump host.
func (s *Server) jumpAuth(ctx context.Context, g Grant) ([]ssh.AuthMethod, error) {
	j := g.Jump
	if j == nil {
		return nil, nil
	}
	return s.authMethods(ctx, j.CredentialType, j.Credential, secretPath(g.OrgID, j.AccountID, j.CredentialTemplate), j.SSHCertificate, j.Username)
}

// verifyGrant is g to sign in again, through the same way and against
// the host keys seen.
func verifyGrant(g Grant, seen hostKeys) Grant {
	check := g
	check.HostKey = seen.target
	if g.Jump != nil {
		j := *g.Jump
		j.HostKey = seen.jump
		check.Jump = &j
	}
	return check
}

// isAuthFailure reports whether err is the target refusing the password.
func isAuthFailure(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

// passwd outcomes.
type passwdResult int

const (
	// passwdUnchanged: the target kept the current password.
	passwdUnchanged passwdResult = iota
	// passwdChanged: passwd took the new password and exited 0.
	passwdChanged
	// passwdUnknown: the new password was sent and passwd's outcome is
	// not known.
	passwdUnknown
)

// runPasswd runs passwd on c in a terminal and answers its prompts: the
// current password when it asks for it, the new one twice. It returns
// whether the password changed and, when it did not or it is unknown,
// why. Nothing passwd prints leaves this function.
func runPasswd(ctx context.Context, c *ssh.Client, current, next string) (passwdResult, string) {
	ctx, cancel := context.WithTimeout(ctx, passwdTimeout)
	defer cancel()
	sess, err := c.NewSession()
	if err != nil {
		return passwdUnchanged, reasonPasswdRefused
	}
	defer func() { _ = sess.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stop()
	if err := sess.RequestPty("dumb", 24, 200, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return passwdUnchanged, reasonPasswdRefused
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return passwdUnchanged, reasonPasswdRefused
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return passwdUnchanged, reasonPasswdRefused
	}
	if err := sess.Start(passwdCommand); err != nil {
		return passwdUnchanged, reasonPasswdRefused
	}
	d := &passwdDialog{current: current, next: next}
	var mu sync.Mutex
	unexpected := false
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				mu.Lock()
				answer, ok := d.feed(buf[:n])
				if !ok {
					unexpected = true
				}
				mu.Unlock()
				if !ok {
					_ = sess.Close()
					return
				}
				if answer != "" {
					if _, err := io.WriteString(stdin, answer+"\n"); err != nil {
						return
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	werr := sess.Wait()
	<-readDone
	mu.Lock()
	defer mu.Unlock()
	var exit *ssh.ExitError
	switch {
	case werr == nil && d.newSent >= 2:
		return passwdChanged, ""
	case werr == nil:
		// passwd ended well without taking the new password twice: it set
		// nothing of ours.
		return passwdUnchanged, reasonPasswdPrompts
	case errors.As(werr, &exit):
		if d.newSent >= 2 && exit.ExitStatus() == 0 {
			return passwdChanged, ""
		}
		if unexpected {
			// Cut short by us: after the new password went twice, the
			// target may have taken it.
			if d.newSent >= 2 {
				return passwdUnknown, reasonPasswdPrompts
			}
			return passwdUnchanged, reasonPasswdPrompts
		}
		return passwdUnchanged, reasonPasswdFailed
	}
	// No exit status: the connection was lost or the time ran out.
	reason := reasonPasswdLost
	if ctx.Err() != nil {
		reason = reasonPasswdTimeout
	}
	if d.newSent >= 2 {
		if unexpected {
			reason = reasonPasswdPrompts
		}
		return passwdUnknown, reason
	}
	if unexpected {
		return passwdUnchanged, reasonPasswdPrompts
	}
	return passwdUnchanged, reason
}

// passwdDialog answers passwd's prompts.
type passwdDialog struct {
	current, next string
	pending       []byte // what passwd printed since the last answer
	total         int
	currentSent   bool
	newSent       int
	answers       int
}

// feed takes what passwd printed and returns the answer to send, "" while
// no prompt is complete. ok is false when passwd asks for something it
// should not: a third new password (refused for its quality), the current
// one twice (refused), too many prompts or too much output.
func (d *passwdDialog) feed(p []byte) (answer string, ok bool) {
	d.total += len(p)
	if d.total > maxPasswdOutput {
		return "", false
	}
	d.pending = append(d.pending, p...)
	line := strings.TrimRight(string(lastLine(d.pending)), " \t")
	if !strings.HasSuffix(line, ":") || !strings.Contains(strings.ToLower(line), "password") {
		return "", true
	}
	d.pending = d.pending[:0]
	d.answers++
	if d.answers > maxPasswdAnswers {
		return "", false
	}
	lower := strings.ToLower(line)
	isNew := strings.Contains(lower, "new") || strings.Contains(lower, "retype") || strings.Contains(lower, "again") ||
		strings.Contains(lower, "re-enter") || strings.Contains(lower, "repeat") || strings.Contains(lower, "confirm")
	if isNew {
		if d.newSent >= 2 {
			return "", false
		}
		d.newSent++
		return d.next, true
	}
	if d.currentSent || d.newSent > 0 {
		return "", false
	}
	d.currentSent = true
	return d.current, true
}

// lastLine returns what follows the last line break of b.
func lastLine(b []byte) []byte {
	if i := bytes.LastIndexAny(b, "\r\n"); i >= 0 {
		return b[i+1:]
	}
	return b
}
