// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
)

// Windows password rotation (ADR-0139, docs/features/PASSWORD-ROTATION.md).
//
// A Windows asset is reached over OpenSSH for Windows. The gateway signs in
// as the account and runs PowerShell with a fixed script, given encoded on
// the command line; the passwords come on standard input, never on a
// command line. The script changes the account's own password with
// NetUserChangePassword (ADSI WinNT://<USERDOMAIN>/<USERNAME>): a local
// account on the machine, a domain account on its domain, without
// administrator rights. A push (ADR-0086) signs in as a privileged account
// and sets a local account's password with SetPassword, creating it first
// when asked. The gateway then signs in with the new password, as for
// passwd. Its exit status says what happened; nothing the target prints
// leaves the gateway, except an HRESULT in its log.

// Windows rotation reasons: codes, not credentials.
//
//nolint:gosec // G101 matches the word password in these names
const (
	reasonWinPolicy  = "password_policy"
	reasonWinCurrent = "current_password_refused"
	reasonWinShell   = "windows_shell_unavailable"
	reasonWinFailed  = "windows_change_failed"
	reasonWinLost    = "windows_connection_lost"
)

// Exit statuses of the scripts.
const (
	winExitChanged = 0
	winExitPolicy  = 2 // the password policy refused it
	winExitCurrent = 3 // the current password is wrong
	winExitFailed  = 4 // another refusal
	winExitMissing = 10
	winExitCreate  = 11
)

// winErrors is the PowerShell that maps the innermost exception's HRESULT
// to an exit status: ERROR_INVALID_PASSWORD and ERROR_LOGON_FAILURE are the
// current password, NERR_PasswordTooShort and ERROR_PASSWORD_RESTRICTION
// the policy (complexity, length, history, minimum age).
const winErrors = `$e=$_.Exception;while($e.InnerException){$e=$e.InnerException};$h=$e.HResult;` +
	`[Console]::Out.WriteLine('hresult='+('{0:x8}' -f $h));` +
	`if($h -in -2147024810,-2147023570){exit 3};if($h -in -2147022651,-2147023571){exit 2};exit 4`

// winChangeScript changes the signed-in account's own password: the
// current one, then the new one, on standard input.
const winChangeScript = `$ErrorActionPreference='Stop';` +
	`$o=[Console]::In.ReadLine();$n=[Console]::In.ReadLine();` +
	`try{([ADSI]('WinNT://'+$env:USERDOMAIN+'/'+$env:USERNAME+',user')).ChangePassword($o,$n);exit 0}catch{` + winErrors + `}`

// winPushScript sets the password of the local account named on its first
// line to its second line, run as an administrator; the third line is
// "create" to create the account when it does not exist (exit 10 when it
// does not and may not be created, 11 when creating it failed).
const winPushScript = `$ErrorActionPreference='Stop';` +
	`$u=[Console]::In.ReadLine();$n=[Console]::In.ReadLine();$c=[Console]::In.ReadLine();` +
	`try{$m=[ADSI]('WinNT://'+$env:COMPUTERNAME+',computer');` +
	`$a=$m.Children|Where-Object{$_.SchemaClassName -eq 'User' -and $_.Name -ieq $u}|Select-Object -First 1}catch{` + winErrors + `};` +
	`if(-not $a){if($c -ne 'create'){exit 10};try{$a=$m.Create('user',$u);$a.SetPassword($n);$a.SetInfo();exit 0}catch{exit 11}};` +
	`try{$a.SetPassword($n);$a.SetInfo();exit 0}catch{` + winErrors + `}`

// winUsername is what a pushed Windows account's name may be: a local
// account (20 characters at most), never DOMAIN\user or user@domain.
var winUsername = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,19}$`)

// powershell is the command that runs script: PowerShell started by the
// account's default shell (cmd.exe or PowerShell), the script encoded as
// UTF-16LE base64 so that no shell quotes it.
func powershell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
		base64.StdEncoding.EncodeToString(b)
}

// winResult is what a script's run says.
type winResult struct {
	status  int  // the exit status, -1 without one
	lost    bool // no exit status: the connection was lost or timed out
	hresult string
}

// runWindows runs script with input on c.
func runWindows(ctx context.Context, c *ssh.Client, script, input string) winResult {
	out := &limitedBuffer{max: 4 << 10}
	err := runKeyCommand(ctx, c, powershell(script), strings.NewReader(input), out)
	r := winResult{hresult: hresultOf(out.String())}
	var exit *ssh.ExitError
	switch {
	case err == nil:
		r.status = winExitChanged
	case errors.As(err, &exit):
		r.status = exit.ExitStatus()
	default:
		r.status, r.lost = -1, true
	}
	return r
}

// hresultOf returns the HRESULT a script printed, "" for none: eight hex
// digits, nothing else of what the target printed.
func hresultOf(out string) string {
	for line := range strings.SplitSeq(out, "\n") {
		h, ok := strings.CutPrefix(strings.TrimSpace(line), "hresult=")
		if ok && len(h) == 8 && strings.Trim(h, "0123456789abcdef") == "" {
			return h
		}
	}
	return ""
}

// rotateWindows changes the password of g's Windows account on its target
// and checks it.
func (s *Server) rotateWindows(rctx context.Context, g Grant, log *slog.Logger, ready func()) (outcome, reason string, unreachable error) {
	if g.CredentialType != "password" {
		return rotationFailed, reasonRotationCredential, nil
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
	if strings.ContainsAny(current+next, "\r\n") {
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
	r := runWindows(rctx, t.Client, winChangeScript, current+"\n"+next+"\n")
	_ = t.Close()
	if r.hresult != "" {
		log.Info("rotation: windows answered", "hresult", r.hresult, "status", r.status)
	}
	switch r.status {
	case winExitPolicy:
		return rotationFailed, reasonWinPolicy, nil
	case winExitCurrent:
		return rotationFailed, reasonWinCurrent, nil
	case winExitFailed:
		return rotationFailed, reasonWinFailed, nil
	}
	// Changed, cut short or ended in a way the script does not: which
	// password signs in settles it.
	failure := reasonWinShell
	if r.lost {
		failure = reasonWinLost
	}
	check := verifyGrant(g, seen)
	vt, err := s.connectWith(rctx, check, passwordAuth(next), jauth, nil)
	if err == nil {
		_ = vt.Close()
		return rotationSucceeded, "", nil
	}
	log.Warn("rotation: the new password did not sign in", "error", err.Error())
	if r.status == winExitChanged {
		failure = reasonVerifyRefused
	}
	if !isAuthFailure(err) {
		return rotationUncertain, reasonVerifyUnreachable, nil
	}
	if ot, oerr := s.connectWith(rctx, check, passwordAuth(current), jauth, nil); oerr == nil {
		_ = ot.Close()
		return rotationFailed, failure, nil
	}
	return rotationUncertain, failure, nil
}

// pushWindows sets the new password of g.Rotation.Push, a local account,
// through g's privileged account, already signed in on c.
func (s *Server) pushWindows(ctx context.Context, c *ssh.Client, check Grant, next string, create bool, jauth []ssh.AuthMethod,
	log *slog.Logger) (outcome, reason string) {
	mode := "keep"
	if create {
		mode = "create"
	}
	r := runWindows(ctx, c, winPushScript, check.Username+"\n"+next+"\n"+mode+"\n")
	if r.hresult != "" {
		log.Info("push: windows answered", "hresult", r.hresult, "status", r.status)
	}
	switch {
	case r.status == winExitMissing:
		return rotationFailed, reasonPushMissing
	case r.status == winExitCreate:
		return rotationFailed, reasonPushNotCreated
	case r.status == winExitPolicy:
		return rotationFailed, reasonWinPolicy
	case !r.lost && r.status != winExitChanged:
		return rotationFailed, reasonPushFailed
	}
	vt, err := s.connectWith(ctx, check, passwordAuth(next), jauth, nil)
	if err == nil {
		_ = vt.Close()
		return rotationSucceeded, ""
	}
	log.Warn("push: the new password did not sign in", "error", err.Error())
	if r.lost {
		return rotationUncertain, reasonPushLost
	}
	return rotationSucceeded, reasonPushUnverified
}
