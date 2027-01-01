// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package proxy is the SSH listener of the gateway (EP-SSH-01,
// docs/features/SSH-GATEWAY.md): it signs the user in through the control
// plane (SSH key or password, then second factor), gets the connection decision with
// the account's credential wrapped for this gateway, unwraps it once,
// connects to the target as the account, and relays the user's sessions.
//
// Only session channels are relayed: shells and commands, and the SFTP
// subsystem through a relay that checks and reports every file operation
// (EP-SSH-03, sftp.go). Port forwarding, agent and X11 forwarding and
// other subsystems are refused. The credential stays in this process's memory
// and is never shown to the user.
package proxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/preauth"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// Unwrapper opens a credential wrapped for this gateway (openbao.Client).
type Unwrapper interface {
	UnwrapKV(ctx context.Context, w openbao.WrappedSecret) (map[string]string, error)
}

// CertUnwrapper also opens the SSH certificate issued for one connection
// (ADR-0120): the key and the certificate of a certificate account.
type CertUnwrapper interface {
	UnwrapSSHCertificate(ctx context.Context, w openbao.WrappedSSHCertificate) (ssh.Signer, *ssh.Certificate, error)
}

// Server accepts SSH connections from users.
type Server struct {
	CP      ControlPlane
	Vault   Unwrapper
	HostKey ssh.Signer
	Log     *slog.Logger
	// Gate, when set, counts the open web terminals and stops new ones
	// when the gateway drains (ADR-0059). The service wraps the other
	// listeners with it.
	Gate *drain.Gate
	// files are the open file browsers, for copies between two targets.
	files fileLinks
	// DialTimeout bounds the connection to a target (default 10s).
	DialTimeout time.Duration
	// TelnetSignIn bounds the sign-in on a Telnet target (30 s by
	// default), and TelnetSettle is the quiet after the password taken as
	// signed in when no shell prompt was recognized (3 s by default,
	// ADR-0074). Tests shorten them.
	TelnetSignIn, TelnetSettle time.Duration
	// Dial connects to a target (net.Dialer by default; tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// HeartbeatInterval is how often an open connection is reported to the
	// control plane, which answers whether to terminate it (default 5s).
	HeartbeatInterval time.Duration
	// ControlPlaneLossLimit is how long an open connection survives without
	// any heartbeat answered by the control plane before the gateway ends
	// it (ReasonControlPlaneLost). Zero keeps connections open however long
	// the control plane stays unreachable.
	ControlPlaneLossLimit time.Duration
	// ReportPatience is how long ends and recording reports are retried
	// while the control plane cannot record them (reportPatience when 0).
	ReportPatience time.Duration
	// Recorder records session channels (EP-SSH-04). When it is set, a
	// channel whose recording cannot start is refused.
	Recorder Recorder
	// Live holds the channels administrators may watch (ADR-0036); it is
	// fed by a LiveRecorder. Nil: no live view.
	Live *Hub
	// Relay passes live views on to the replica that holds a connection
	// (ADR-0038): the Enterprise build's. Nil: views of connections held
	// elsewhere end at once.
	Relay ViewRelay
	// Connectors reaches the sites of connectors (ADR-0042): the
	// Enterprise build's links (ADR-0111). Nil: a grant that goes through
	// one fails.
	Connectors ConnectorDialer
	// Guacd is the address of the guacd next to the gateway, on loopback
	// (ADR-0067); empty: no remote desktops.
	Guacd string
	// Browser is the browser service of web sessions (ADR-0125), which
	// guacd draws as desktops; nil: no web sessions.
	Browser *BrowserClient
	// RDPTLS is the TLS configuration of the RDP listener of native
	// clients (ADR-0109).
	RDPTLS *tls.Config
	// DriveDir holds the exchange drives of native clients (ADR-0135), a
	// directory shared with guacd at the same path; empty: no drive.
	DriveDir string
	// DriveMaxFile bounds a file copied through the exchange drive; 0:
	// DefaultDriveMaxFile.
	DriveMaxFile int64

	signInAttempt time.Duration // tests shorten the 2-minute attempt
	wg            sync.WaitGroup
	preauth       preauth.Limiter
}

// Messages shown to the user. They never say why access was refused, but
// for a frozen asset (ADR-0046): the asset is suspect, not the user.
const (
	msgUsage            = "Log in as <user> for the menu, or as <user>#<account>@<asset>, for example: ssh 'alice#root@web-01'@bastion"
	msgDenied           = "Access denied."
	msgAssetFrozen      = "This asset is frozen by BastionOS panic mode: no new connection until an administrator lifts the freeze."
	msgRelay            = "This account cannot sign in from outside. Ask your administrator."
	msgNotFound         = "No such account on that asset."
	msgAmbiguous        = "This asset exists in several of your organizations: add #<organization> to the login name."
	msgNoSecret         = "This account has no credential configured. Ask an administrator."
	msgUnavailable      = "BastionOS is temporarily unavailable. Retry later."
	msgSSOFirst         = "Sign in to the BastionOS web console with single sign-on, then retry."
	msgPasswordExpired  = "Your password has to be changed in your organization's directory (on a Windows session, for example), then retry."
	msgEnroll           = "Set up your authenticator app in the BastionOS web console first."
	msgApprovalWait     = "A reviewer must confirm this sign-in. Waiting..."
	msgApprovalExpired  = "Nobody confirmed this sign-in in time."
	msgTarget           = "BastionOS could not open a session on the target."
	msgTargetAddress    = "The address of this asset is not one BastionOS connects to (loopback, link-local or a BastionOS service): the connection was refused. Ask an administrator."
	msgHostKey          = "The target's host key changed: the connection was refused. Ask an administrator to check the host."
	msgRDPCertificate   = "The remote desktop's certificate changed: the connection was refused. Ask an administrator to check the host."
	msgRDPNoTLS         = "The remote desktop does not offer TLS, so its certificate cannot be checked: the connection was refused. Ask an administrator."
	msgJumpHostKey      = "The host key of the zone's jump host changed: the connection was refused. Ask an administrator to check the jump host."
	msgNoLink           = "The site connector of this asset's zone is not connected to this gateway. Retry in a moment, or ask an administrator."
	msgConnectorDenied  = "The site connector does not allow this destination. Ask an administrator to check the connector's allowed networks."
	msgShellNoTerminal  = "A shell without a terminal is refused: BastionOS command policies apply to this connection. Use ssh -t, or run one command."
	msgRecording        = "Session recording is unavailable: BastionOS does not open unrecorded sessions. Retry later."
	msgWatchGone        = "This connection is not open on this gateway any more."
	msgTelnetCredential = "This account has no password: BastionOS signs in on Telnet targets with a password only."
	msgTelnetSignIn     = "BastionOS could not sign in on the Telnet target with this account. Ask an administrator to check its password."
)

// ParseLogin splits "<user>#<account>@<asset>[#<org>]" (see the control
// plane's connect.ParseLogin; the two must agree).
func ParseLogin(s string) (string, Target, bool) {
	user, rest, ok := strings.Cut(s, "#")
	if !ok || user == "" {
		return "", Target{}, false
	}
	var t Target
	if i := strings.LastIndexByte(rest, '#'); i >= 0 {
		rest, t.Org = rest[:i], rest[i+1:]
		if t.Org == "" {
			return "", Target{}, false
		}
	}
	i := strings.LastIndexByte(rest, '@')
	if i <= 0 || i == len(rest)-1 {
		return "", Target{}, false
	}
	t.Account, t.Asset = rest[:i], rest[i+1:]
	return user, t, true
}

// conn is the state of one user connection.
type conn struct {
	s      *Server
	client string // user's address
	// relay is the access relay the user came through (ADR-0043), or "".
	relay   string
	session string // control plane session token
	// unrevoked holds tokens whose revocation failed, retried at the
	// next logout.
	unrevoked []string
	grant     Grant
	granted   bool
	// menu is the user who signed in for the terminal menu (ADR-0161),
	// without naming a target; "" otherwise.
	menu string
	// tries counts the sign-ins that asked for a password or a code.
	tries int
	// key is the user's SSH key verified on this connection, once a second
	// factor is asked for after it (keys.go).
	key ssh.PublicKey
	// banner shows text during a sign-in with a key; nil before.
	banner func(string)
	// extend moves the deadline of the connection, while a sign-in waits
	// for a reviewer (ADR-0137); nil in tests.
	extend func(time.Duration)
}

func clientAddr(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().String()
}

// say shows text to the user during authentication.
func say(challenge ssh.KeyboardInteractiveChallenge, text string) {
	_, _ = challenge("", text, nil, nil)
}

// maxTries is how many times one connection may give a password or a code;
// the SSH library allows more failures (maxAuthTries), for the keys a client
// offers in turn.
const (
	maxTries     = 3
	maxAuthTries = 6
)

var errTooManyTries = errors.New("too many sign-ins on this connection")

// loginTarget reads a login name: a target, or the user's name alone for
// the terminal menu (ADR-0161).
func loginTarget(login string) (user string, target Target, menu, ok bool) {
	if login != "" && !strings.Contains(login, "#") {
		return login, Target{}, true, true
	}
	user, target, ok = ParseLogin(login)
	return user, target, false, ok
}

// authenticate is the keyboard-interactive callback: password, code when
// the user has a second factor, then the connection decision.
func (c *conn) authenticate(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	if c.tries++; c.tries > maxTries {
		return nil, errTooManyTries
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.s.attemptTimeout())
	defer cancel()
	c.logout() // a previous attempt of this connection
	if isTicket(meta.User()) {
		// A native client opened by the BastionOS client (ADR-0130): the
		// login name is a ticket of the console, nothing is asked.
		return c.redeemNative(ctx, meta.User(), challenge)
	}
	user, _, _, ok := loginTarget(meta.User())
	if !ok {
		say(challenge, msgUsage)
		return nil, errors.New("malformed login name")
	}
	answers, err := challenge("", "BastionOS: "+user, []string{"Password: "}, []bool{false})
	if err != nil || len(answers) != 1 || answers[0] == "" {
		return nil, errors.New("no password")
	}
	sess, err := c.s.CP.Login(ctx, user, answers[0], c.client, c.relay)
	if err != nil {
		return nil, c.refuse(challenge, "login", err)
	}
	c.session = sess.Token
	return c.signedIn(ctx, meta.User(), sess, challenge)
}

// signedIn completes a sign-in once the control plane opened its session,
// after a password or a key: code when the user has a second factor,
// review when a rule asks for one, then the connection decision, or the
// menu.
func (c *conn) signedIn(ctx context.Context, login string, sess Session, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	user, target, menu, ok := loginTarget(login)
	if !ok {
		c.logout()
		return nil, errors.New("malformed login name")
	}
	state := sess.MFAState
	if sess.MFAState == "verify" {
		answers, err := challenge("", "", []string{"Authenticator code (or recovery code): "}, []bool{false})
		if err != nil || len(answers) != 1 || answers[0] == "" {
			c.logout()
			return nil, errors.New("no code")
		}
		next, err := c.s.CP.SecondFactor(ctx, c.session, strings.TrimSpace(answers[0]), c.client)
		if err != nil {
			c.logout()
			return nil, c.refuse(challenge, "second factor", err)
		}
		c.session, state = next.Token, next.MFAState
	}
	if state == "approval" {
		// A sign-in rule holds the sign-in for a reviewer (ADR-0137).
		if err := c.awaitApproval(challenge); err != nil {
			c.logout()
			c.s.Log.Info("ssh sign-in not confirmed", "client_address", c.client, "relay_id", c.relay, "error", err.Error())
			return nil, err
		}
		// The wait may have outlasted the attempt: the decision has its own
		// time.
		actx, acancel := context.WithTimeout(context.Background(), c.s.attemptTimeout())
		defer acancel()
		ctx = actx
	}
	if menu {
		// What is opened is decided from the menu, target by target.
		c.menu = user
		c.s.Log.Info("ssh menu opened", "user", user, "client_address", c.client, "relay_id", c.relay)
		return &ssh.Permissions{}, nil
	}
	g, err := c.authorize(ctx, target, challenge)
	if err != nil {
		c.logout()
		return nil, err
	}
	c.grant, c.granted = g, true
	c.s.Log.Info("ssh connection authorized", "connection_id", g.ID, "user", user, "asset", g.AssetName,
		"account", g.Username, "client_address", c.client, "relay_id", c.relay)
	return &ssh.Permissions{}, nil
}

// authorize asks the control plane for a connection to target, waiting for
// a reviewer when an access policy asks for one. A refusal has been told to
// the user.
func (c *conn) authorize(ctx context.Context, target Target, challenge ssh.KeyboardInteractiveChallenge) (Grant, error) {
	target.Relay = c.relay
	g, err := c.s.CP.Authorize(ctx, c.session, target, c.client)
	var held *APIError
	if errors.As(err, &held) && held.Code == codeConfirmationRequired {
		// An access policy asks a reviewer to confirm the connection
		// (ADR-0138): wait, then ask again. The wait outlasts a sign-in
		// attempt: only the end of the connection interrupts it.
		wctx, stop := context.WithCancel(context.WithoutCancel(ctx))
		defer stop()
		defer context.AfterFunc(ctx, func() {
			if errors.Is(ctx.Err(), context.Canceled) {
				stop()
			}
		})()
		if err := c.awaitConfirmation(wctx, challenge, held.OrgID, held.ReviewID); err != nil {
			c.s.Log.Info("ssh connection not confirmed", "client_address", c.client, "relay_id", c.relay, "error", err.Error())
			return Grant{}, err
		}
		actx, acancel := context.WithTimeout(wctx, c.s.attemptTimeout())
		defer acancel()
		g, err = c.s.CP.Authorize(actx, c.session, target, c.client)
	}
	if err != nil {
		return Grant{}, c.refuse(challenge, "authorize", err)
	}
	return g, nil
}

// redeemNative signs in a native SSH or SFTP client with a ticket of the
// console (ADR-0130): issued with client native, for a shell or for files,
// bound to the console session that asked for it and decided again by the
// control plane now. Any other ticket (a desktop, Telnet, an ad hoc
// command, a rotation) opens nothing here.
func (c *conn) redeemNative(ctx context.Context, ticket string, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	g, err := c.s.CP.Terminal(ctx, ticket, c.relay)
	if err != nil {
		return nil, c.refuse(challenge, "native ticket", err)
	}
	switch {
	case (g.Mode != "" && g.Mode != "ssh" && g.Mode != "sftp") || (g.Protocol != "" && g.Protocol != "ssh"):
		c.s.end(g, true, "control_plane_refused")
		say(challenge, msgUnavailable)
		return nil, fmt.Errorf("native ticket of mode %q", g.Mode)
	case g.Mode == "sftp" && !g.May("download") && !g.May("upload"):
		c.s.end(g, true, "files_not_allowed")
		say(challenge, msgDenied)
		return nil, errors.New("native ticket: files not allowed")
	case g.Mode != "sftp" && !g.May("connect"):
		c.s.end(g, true, "shell_not_allowed")
		say(challenge, msgDenied)
		return nil, errors.New("native ticket: shell not allowed")
	}
	c.grant, c.granted = g, true
	c.s.Log.Info("ssh connection authorized", "connection_id", g.ID, "asset", g.AssetName, "account", g.Username,
		"client_address", c.client, "relay_id", c.relay, "client", "native")
	return &ssh.Permissions{}, nil
}

// refuse tells the user what they may know about err and returns it.
func (c *conn) refuse(challenge ssh.KeyboardInteractiveChallenge, step string, err error) error {
	msg := ""
	switch Code(err) {
	case "INVALID_CREDENTIALS", "INVALID_CODE", "UNAUTHENTICATED":
	case "RATE_LIMITED":
		msg = "Too many attempts. Retry in a few minutes."
	case "MFA_ENROLL_REQUIRED":
		msg = msgEnroll
	case "SSO_REQUIRED":
		msg = msgSSOFirst
	case "PASSWORD_EXPIRED":
		msg = msgPasswordExpired
	case "ACCESS_DENIED":
		msg = msgDenied
		if AssetFrozen(err) {
			msg = msgAssetFrozen
		}
	case "RELAY_REFUSED":
		msg = msgRelay
	case "TARGET_NOT_FOUND":
		msg = msgNotFound
	case "AMBIGUOUS_TARGET":
		msg = msgAmbiguous
	case "NO_SECRET":
		msg = msgNoSecret
	default:
		msg = msgUnavailable
	}
	if msg != "" {
		say(challenge, msg)
	}
	c.s.Log.Info("ssh authentication refused", "step", step, "client_address", c.client, "relay_id", c.relay, "error", err.Error())
	return err
}

// logout revokes the control plane session. It uses its own bounded
// context, so that an attempt that ran out of time still revokes its
// session; a token whose revocation fails is kept and retried at the next
// logout of the connection (the last one is at its end).
func (c *conn) logout() {
	c.granted = false
	if c.session != "" {
		c.unrevoked = append(c.unrevoked, c.session)
		c.session = ""
	}
	if len(c.unrevoked) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var failed []string
	for _, tok := range c.unrevoked {
		if err := c.s.CP.Logout(ctx, tok); err != nil {
			c.s.Log.Warn("logout failed", "error", err.Error())
			failed = append(failed, tok)
		}
	}
	c.unrevoked = failed
}

// Serve accepts connections on ln until ctx ends, then closes the open
// ones and waits for them.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	defer s.wg.Wait()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, drain.ErrDraining) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(ctx, nc)
		}()
	}
}

func (s *Server) handle(ctx context.Context, nc net.Conn) {
	s.serve(ctx, nc, clientAddr(nc.RemoteAddr()), "")
}

// ServeRelayed serves, until it ends, the SSH connection of a user at
// client who came through access relay relay (ADR-0043): the Enterprise
// build's entry listener (ADR-0111) hands over what the relay entry
// carried. The control plane decides what a user through a relay may do;
// relay only restricts.
func (s *Server) ServeRelayed(ctx context.Context, nc net.Conn, client, relay string) {
	s.serve(ctx, nc, client, relay)
}

// serve serves the SSH connection of a user at client, who came through
// relay ("" when directly).
func (s *Server) serve(ctx context.Context, nc net.Conn, client, relay string) {
	defer func() { _ = nc.Close() }()
	// A source with too many connections still signing in, or opening
	// them too fast, gets none (PT5-SSH-02).
	// One line per source and minute, with the count (C1 of 10/12).
	if ok, n := s.preauth.Acquire(client); !ok {
		if n > 0 {
			s.Log.Info("ssh connections refused: too many from this source before sign-in",
				"client_address", client, "relay_id", relay, "refused", n)
		}
		return
	}
	preauth := true
	releasePreauth := func() {
		if preauth {
			preauth = false
			s.preauth.Release(client)
		}
	}
	defer releasePreauth()
	c := &conn{s: s, client: client, relay: relay, extend: func(d time.Duration) { _ = nc.SetDeadline(time.Now().Add(d)) }}
	cfg := &ssh.ServerConfig{
		Config:                      sshAlgorithms(),
		KeyboardInteractiveCallback: c.authenticate,
		PublicKeyAuthAlgorithms:     userKeyAlgorithms,
		PublicKeyCallback:           c.keyOffered,
		VerifiedPublicKeyCallback:   c.keyVerified,
		PreAuthConnCallback: func(pc ssh.ServerPreAuthConn) {
			c.banner = func(text string) { _ = pc.SendAuthBanner(text + "\r\n") }
		},
		MaxAuthTries:  maxAuthTries,
		ServerVersion: "SSH-2.0-BastionOS",
		// Called once the key exchange is done, when the client first
		// asks to sign in: from there, the sign-in has its own time.
		BannerCallback: func(ssh.ConnMetadata) string {
			_ = nc.SetDeadline(time.Now().Add(signInTimeout))
			return ""
		},
	}
	cfg.AddHostKey(s.HostKey)
	// The key exchange must finish in kexTimeout, the sign-in in
	// signInTimeout; a gateway that stops interrupts it so that its
	// sessions are revoked before it exits.
	_ = nc.SetDeadline(time.Now().Add(kexTimeout))
	stopHandshake := context.AfterFunc(ctx, func() { _ = nc.Close() })
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	stopHandshake()
	releasePreauth()
	if err != nil {
		if c.granted {
			// Authorized but the handshake did not complete.
			s.end(c.grant, true, "client_disconnected")
		}
		c.logout()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	c.extend = nil // signed in: nothing bounds the connection any more
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	if c.menu != "" {
		s.serveMenu(ctx, c, chans)
		c.logout()
		s.Log.Info("ssh menu closed", "user", c.menu, "client_address", c.client, "relay_id", c.relay)
		return
	}

	g := c.grant
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	o, msg := s.openGrant(cctx, g)
	if o == nil {
		c.logout()
		refuseChannels(chans, msg)
		return
	}
	target := o.target
	defer func() { _ = target.Close() }()
	done := make(chan string, 3)
	go func() { _ = sc.Wait(); done <- "client_disconnected" }()
	go func() { _ = target.Wait(); done <- "target_closed" }()
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)
	var sessions sync.WaitGroup
	go func() {
		channel := 0
		for nch := range chans {
			if nch.ChannelType() != "session" {
				_ = nch.Reject(ssh.Prohibited, "only sessions are allowed through BastionOS")
				continue
			}
			channel++
			channel := channel // each goroutine keeps its own number
			sessions.Add(1)
			go func() {
				defer sessions.Done()
				s.relayChannel(cctx, nch, o, channel, false)
			}()
		}
	}()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = "expired"
		if ctx.Err() != nil {
			reason = "gateway_shutdown"
		}
	}
	stopHeartbeat()
	_ = sc.Close()
	_ = target.Close()
	sessions.Wait()
	s.end(c.grant, false, reason)
	c.logout()
	s.Log.Info("ssh connection ended", "connection_id", g.ID, "reason", reason)
}

// openedGrant is a grant whose connection to the target is open and
// recorded as started.
type openedGrant struct {
	grant  Grant
	target shellConn
	policy *cmdpolicy.Set
}

// openGrant opens the target of g. When it cannot, it records the end of the
// connection and returns nil with what to tell the user.
func (s *Server) openGrant(ctx context.Context, g Grant) (*openedGrant, string) {
	policy, err := cmdpolicy.Compile(g.CommandPolicies)
	if err != nil {
		// A policy the gateway cannot read is never skipped.
		s.Log.Error("command policies unreadable: connection refused", "connection_id", g.ID, "error", err.Error())
		s.end(g, true, "command_policy_invalid")
		return nil, msgUnavailable
	}
	target, err := s.connectShell(ctx, g)
	if err != nil {
		reason, _, msg := connectFailure(err)
		s.Log.Warn("target connection failed", "connection_id", g.ID, "protocol", g.Protocol, "error", err.Error())
		s.end(g, true, reason)
		return nil, msg
	}
	if err := s.CP.Start(ctx, g); err != nil {
		s.Log.Warn("ssh connection start refused", "connection_id", g.ID, "error", err.Error())
		_ = target.Close()
		s.end(g, true, "control_plane_refused")
		return nil, msgUnavailable
	}
	return &openedGrant{grant: g, target: target, policy: policy}, ""
}

// relayChannel relays one session channel of an opened grant, recorded and
// under its policies. menu: the terminal menu opened it.
func (s *Server) relayChannel(ctx context.Context, nch ssh.NewChannel, o *openedGrant, channel int, menu bool) {
	g := o.grant
	var rec ChannelRecording
	if s.Recorder != nil {
		var err error
		if rec, err = s.Recorder.Begin(ctx, g, channel); err != nil {
			s.Log.Error("session recording unavailable: channel refused", "connection_id", g.ID,
				"channel", channel, "error", err.Error())
			_ = nch.Reject(ssh.ResourceShortage, msgRecording)
			return
		}
		defer rec.Finish()
	}
	pol := sessionPolicy{connect: g.May("connect"), log: s.Log.With("connection_id", g.ID, "channel", channel),
		shellOnly: g.Protocol == ProtocolTelnet, menu: menu}
	pol.commands = newCommandLog(channel, commandReporter(s.CP, g, pol.log), o.policy)
	pol.commands.holdFor(s.CP, g, pol.log)
	if (g.May("download") || g.May("upload")) && !pol.shellOnly {
		report := transferReporter(s.CP, g, pol.log)
		pol.sftp = func(toClient, toServer io.Writer) *sftpRelay {
			return newSFTPRelay(g, channel, report, pol.log, toClient, toServer)
		}
	}
	relaySession(nch, o.target, rec, pol)
}

// ReasonTerminated ends a connection an administrator terminated.
const ReasonTerminated = "terminated"

// ReasonControlPlaneLost ends a connection whose heartbeats have gone
// unanswered for longer than ControlPlaneLossLimit: termination requests
// and policy changes cannot reach the gateway meanwhile.
const ReasonControlPlaneLost = "control_plane_lost"

// lossLimit is the loss limit in force: the installation setting last
// heard from the control plane (ADR-0047), ControlPlaneLossLimit until
// one was.
func (s *Server) lossLimit() time.Duration {
	if h, ok := s.CP.(interface {
		LossLimit(fallback time.Duration) time.Duration
	}); ok {
		return h.LossLimit(s.ControlPlaneLossLimit)
	}
	return s.ControlPlaneLossLimit
}

func (s *Server) heartbeatInterval() time.Duration {
	if s.HeartbeatInterval > 0 {
		return s.HeartbeatInterval
	}
	return 5 * time.Second
}

// heartbeat reports the open connection to the control plane until ctx
// ends. It sends ReasonTerminated on done when an administrator asked for
// the connection to end, or when the control plane no longer holds it
// open. Other errors (control plane unreachable) are logged, and the
// connection stays open until ControlPlaneLossLimit has passed since the
// last answered heartbeat; then it sends ReasonControlPlaneLost.
func (s *Server) heartbeat(ctx context.Context, g Grant, done chan<- string) {
	t := time.NewTicker(s.heartbeatInterval())
	defer t.Stop()
	lastAnswer := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		terminate, err := s.CP.Heartbeat(rctx, g)
		cancel()
		reason := ReasonTerminated
		switch {
		case err == nil && !terminate:
			lastAnswer = time.Now()
			continue
		case err != nil && Code(err) != "CONNECTION_STATE":
			if ctx.Err() != nil {
				return
			}
			lost := time.Since(lastAnswer)
			limit := s.lossLimit()
			if limit <= 0 || lost < limit {
				s.Log.Warn("ssh connection heartbeat failed", "connection_id", g.ID, "error", err.Error(),
					"unanswered_for", lost.Round(time.Second).String())
				continue
			}
			s.Log.Warn("ssh connection ended: the control plane has not answered its heartbeats",
				"connection_id", g.ID, "unanswered_for", lost.Round(time.Second).String(), "limit", limit.String())
			reason = ReasonControlPlaneLost
		default:
			s.Log.Info("ssh connection terminated by the control plane", "connection_id", g.ID)
		}
		select {
		case done <- reason:
		default:
		}
		return
	}
}

// end records the end of a connection. While the control plane cannot
// record it, it is retried in the background for reportPatience
// (ADR-0039).
func (s *Server) end(g Grant, failed bool, reason string) {
	try := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.CP.End(ctx, g, failed, reason)
	}
	err := try()
	if err == nil {
		return
	}
	s.Log.Warn("could not record the end of a connection", "connection_id", g.ID, "error", err.Error())
	if !transient(err) {
		return
	}
	go func() {
		if err := patiently(s.reportPatience(), 5*time.Second, try, nil); err != nil {
			s.Log.Error("the end of a connection was never recorded", "connection_id", g.ID, "reason", reason, "error", err.Error())
			return
		}
		s.Log.Info("the end of a connection was recorded late", "connection_id", g.ID, "reason", reason)
	}()
}

func (s *Server) reportPatience() time.Duration {
	if s.ReportPatience > 0 {
		return s.ReportPatience
	}
	return reportPatience
}

// refuseChannels answers the user's first session with msg on stderr and
// an exit status of 1, and closes the rest.
func refuseChannels(chans <-chan ssh.NewChannel, msg string) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case nch, ok := <-chans:
		if !ok {
			return
		}
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.ConnectionFailed, msg)
			return
		}
		ch, reqs, err := nch.Accept()
		if err != nil {
			return
		}
		defer func() { _ = ch.Close() }()
		// Answer once the user asked for a shell or a command, so that the
		// message reaches them.
		for {
			select {
			case r, ok := <-reqs:
				if !ok {
					return
				}
				run := r.Type == "shell" || r.Type == "exec"
				_ = r.Reply(run || r.Type == "pty-req", nil)
				if run {
					_, _ = io.WriteString(ch.Stderr(), msg+"\r\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
					return
				}
			case <-timer.C:
				return
			}
		}
	case <-timer.C:
	}
}

// target is the gateway's SSH connection to the target. Channels the
// target opens towards the user and its global requests are refused
// (ssh.NewClient does so for types nobody asked to handle).
type target struct {
	*ssh.Client
}

var (
	errHostKey     = errors.New("host key not trusted")
	errJumpHostKey = errors.New("jump host key not trusted")
)

// connectFailure is the reason recorded, the code and the message shown
// when the session to the target could not be opened.
func connectFailure(err error) (reason, code, msg string) {
	switch {
	case errors.Is(err, errJumpHostKey):
		return "jump_host_key_mismatch", "HOST_KEY_MISMATCH", msgJumpHostKey
	case errors.Is(err, errHostKey):
		return "host_key_mismatch", "HOST_KEY_MISMATCH", msgHostKey
	case errors.Is(err, errRDPCertificate):
		return "rdp_certificate_mismatch", "CERTIFICATE_MISMATCH", msgRDPCertificate
	case errors.Is(err, errRDPNoTLS):
		return "rdp_tls_unavailable", "TARGET_UNAVAILABLE", msgRDPNoTLS
	case errors.Is(err, targetguard.ErrDenied):
		return targetguard.ReasonDenied, "TARGET_UNAVAILABLE", msgTargetAddress
	case errors.Is(err, ErrNoLink):
		return "connector_not_connected", "CONNECTOR_UNAVAILABLE", msgNoLink
	case errors.Is(err, ErrConnectorRefused):
		return "connector_refused", "CONNECTOR_REFUSED", msgConnectorDenied
	case errors.Is(err, errTelnetCredential):
		return "credential_unsupported", "TARGET_UNAVAILABLE", msgTelnetCredential
	case errors.Is(err, errTelnetLogin), errors.Is(err, errTelnetPrompt):
		return "target_sign_in_failed", "TARGET_UNAVAILABLE", msgTelnetSignIn
	}
	return "target_unavailable", "TARGET_UNAVAILABLE", msgTarget
}

// credentialPath is the only secret path the grant's credential may name:
// the account's own, or the shared secret of the reusable account it
// follows (ADR-0028), always in the grant's organization.
func credentialPath(g Grant) string {
	return secretPath(g.OrgID, g.AccountID, g.CredentialTemplate)
}

func secretPath(org, account, template string) string {
	if template != "" {
		return "orgs/" + org + "/templates/" + template
	}
	return "orgs/" + org + "/accounts/" + account
}

// credentialCertificate is the credential type of an account that signs
// in with a certificate issued for each connection: an SSH certificate on
// an SSH target (ADR-0120).
const credentialCertificate = "certificate"

// authMethods unwraps a credential, which must be the one at path, and
// returns how to sign in with it as user. A certificate account signs in
// with cert, the key and SSH certificate issued for the connection, then
// with its optional password.
func (s *Server) authMethods(ctx context.Context, typ string, w openbao.WrappedSecret, path string, cert *openbao.WrappedSSHCertificate, user string) ([]ssh.AuthMethod, error) {
	if typ == credentialCertificate {
		return s.certificateAuth(ctx, w, path, cert, user)
	}
	if w.Path != path {
		return nil, fmt.Errorf("credential is for %q, not the account", w.Path)
	}
	secret, err := s.Vault.UnwrapKV(ctx, w)
	if err != nil {
		return nil, fmt.Errorf("unwrap: %w", err)
	}
	switch typ {
	case "password":
		pw := secret["password"]
		if pw == "" {
			return nil, errors.New("credential has no password")
		}
		return passwordAuth(pw), nil
	case "ssh_key":
		signer, err := keySigner(secret)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return nil, fmt.Errorf("unsupported credential type %q", typ)
}

// errNoSSHCertificate means a certificate account came without the
// certificate of its connection: a control plane that does not issue them.
var errNoSSHCertificate = errors.New("the certificate account has no SSH certificate")

// certificateAuth unwraps the SSH certificate of a connection, which must
// be for user, and the account's password when it has one.
func (s *Server) certificateAuth(ctx context.Context, w openbao.WrappedSecret, path string, cert *openbao.WrappedSSHCertificate, user string) ([]ssh.AuthMethod, error) {
	cu, ok := s.Vault.(CertUnwrapper)
	if cert == nil || !ok {
		return nil, errNoSSHCertificate
	}
	if cert.Principal != user {
		return nil, fmt.Errorf("the SSH certificate is for %q, not the account", cert.Principal)
	}
	signer, _, err := cu.UnwrapSSHCertificate(ctx, *cert)
	if err != nil {
		return nil, fmt.Errorf("unwrap the SSH certificate: %w", err)
	}
	if w.Token == "" {
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	pw, err := s.unwrapPassword(ctx, w, path)
	if err != nil {
		return nil, err
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("the SSH certificate's key cannot choose its signature algorithm")
	}
	g := &certSigner{AlgorithmSigner: as}
	return append([]ssh.AuthMethod{ssh.PublicKeys(g)}, afterCertificate(g, pw)...), nil
}

// certSigner notes that the server asked for a signature with the
// certificate: the client signs only once the server has said the key
// would be accepted (RFC 4252 §7), so the server trusts the authority.
type certSigner struct {
	ssh.AlgorithmSigner
	signed atomic.Bool
}

func (c *certSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	c.signed.Store(true)
	return c.AlgorithmSigner.Sign(r, data)
}

func (c *certSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	c.signed.Store(true)
	return c.AlgorithmSigner.SignWithAlgorithm(r, data, algorithm)
}

// errPasswordBeforeCertificate refuses the password of a certificate
// account on a server that did not accept the certificate: the password
// is a second step after it, never a way around it (removing the
// authority from the server must cut BastionOS off).
var errPasswordBeforeCertificate = errors.New("the server did not accept the SSH certificate: its password is not offered alone")

// afterCertificate is the password of a certificate account, offered
// only once the server has accepted the certificate (a server asking for
// both, AuthenticationMethods publickey,password).
func afterCertificate(c *certSigner, pw string) []ssh.AuthMethod {
	return []ssh.AuthMethod{
		ssh.PasswordCallback(func() (string, error) {
			if !c.signed.Load() {
				return "", errPasswordBeforeCertificate
			}
			return pw, nil
		}),
		ssh.KeyboardInteractive(func(_, _ string, qs []string, echos []bool) ([]string, error) {
			if !c.signed.Load() {
				return nil, errPasswordBeforeCertificate
			}
			out := make([]string, len(qs))
			for i := range qs {
				if !echos[i] {
					out[i] = pw
				}
			}
			return out, nil
		}),
	}
}

// keySigner parses the private key of an ssh_key secret.
func keySigner(secret map[string]string) (ssh.Signer, error) {
	var signer ssh.Signer
	var err error
	if pp := secret["passphrase"]; pp != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(secret["private_key"]), []byte(pp))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(secret["private_key"]))
	}
	if err != nil {
		return nil, errors.New("credential holds no usable private key")
	}
	return signer, nil
}

// unwrapSigner unwraps an ssh_key credential, which must be the one at
// path.
func (s *Server) unwrapSigner(ctx context.Context, w openbao.WrappedSecret, path string) (ssh.Signer, error) {
	if w.Path != path {
		return nil, fmt.Errorf("credential is for %q, not the account", w.Path)
	}
	secret, err := s.Vault.UnwrapKV(ctx, w)
	if err != nil {
		return nil, fmt.Errorf("unwrap: %w", err)
	}
	return keySigner(secret)
}

// passwordAuth signs in with pw, by password or keyboard-interactive.
func passwordAuth(pw string) []ssh.AuthMethod {
	return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, echos []bool) ([]string, error) {
		out := make([]string, len(qs))
		for i := range qs {
			if !echos[i] {
				out[i] = pw
			}
		}
		return out, nil
	})}
}

// unwrapPassword unwraps a password credential, which must be the one at
// path.
func (s *Server) unwrapPassword(ctx context.Context, w openbao.WrappedSecret, path string) (string, error) {
	if w.Path != path {
		return "", fmt.Errorf("credential is for %q, not the account", w.Path)
	}
	secret, err := s.Vault.UnwrapKV(ctx, w)
	if err != nil {
		return "", fmt.Errorf("unwrap: %w", err)
	}
	if secret["password"] == "" {
		return "", errors.New("credential has no password")
	}
	return secret["password"], nil
}

// hop is one SSH connection the gateway opens: to the jump host of a
// zone, or to the target.
type hop struct {
	addr, user string
	auth       []ssh.AuthMethod
	trusted    string // the host key the control plane trusts, "" before the first connection
	jump       bool
	mismatch   error   // returned when the control plane refuses the key
	seen       *string // when not nil, receives the key once accepted
}

// open opens the SSH connection of h over nc, checking the host key with
// the control plane.
func (s *Server) open(ctx context.Context, g Grant, h hop, nc net.Conn) (*ssh.Client, error) {
	var hostKeyErr error
	cfg := &ssh.ClientConfig{
		User: h.user,
		Auth: h.auth,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			if h.seen != nil {
				*h.seen = ""
			}
			if h.trusted != "" && subtle.ConstantTimeCompare([]byte(line), []byte(h.trusted)) == 1 {
				if h.seen != nil {
					*h.seen = line
				}
				return nil
			}
			// First connection (trusted now) or a different key (refused and
			// recorded): the control plane decides.
			if err := s.CP.HostKey(ctx, g, line, h.jump); err != nil {
				if Code(err) == "HOST_KEY_MISMATCH" {
					hostKeyErr = h.mismatch
					return h.mismatch
				}
				return err
			}
			if h.seen != nil {
				*h.seen = line
			}
			return nil
		},
		Timeout:       s.dialTimeout(),
		ClientVersion: "SSH-2.0-BastionOS",
	}
	// A channel through a jump host has no deadlines: the handshake is
	// bounded by closing the connection instead.
	timer := time.AfterFunc(s.dialTimeout(), func() { _ = nc.Close() })
	cc, chans, reqs, err := ssh.NewClientConn(nc, h.addr, cfg)
	if !timer.Stop() && err == nil {
		_ = cc.Close()
		err = errors.New("handshake timed out")
	}
	if err != nil {
		_ = nc.Close()
		if hostKeyErr != nil {
			return nil, hostKeyErr
		}
		return nil, fmt.Errorf("ssh to %s: %w", h.addr, err)
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

// connect unwraps the credential and opens the SSH connection to the
// target as the account. When the asset is in a zone (ADR-0040), it first
// signs in on the zone's jump host as the jump account, and reaches the
// target through it (a direct-tcpip channel): the jump host sees only an
// encrypted stream, and the target's host key is checked as for a direct
// connection.
func (s *Server) connect(ctx context.Context, g Grant) (*target, error) {
	auth, err := s.authMethods(ctx, g.CredentialType, g.Credential, credentialPath(g), g.SSHCertificate, g.Username)
	if err != nil {
		return nil, err
	}
	return s.connectWith(ctx, g, auth, nil, nil)
}

// connectShell opens the connection a shell runs on: SSH, or Telnet for
// a grant of that protocol (ADR-0074).
func (s *Server) connectShell(ctx context.Context, g Grant) (shellConn, error) {
	if g.Protocol == ProtocolTelnet {
		return s.connectTelnet(ctx, g)
	}
	return s.connect(ctx, g)
}

// hostKeys receives the host keys the hops of a connection presented,
// once accepted.
type hostKeys struct{ target, jump string }

// connectWith is connect with the target's auth methods given: jauth,
// when not nil, signs in on the jump host instead of unwrapping its
// credential; seen, when not nil, receives the host keys accepted.
func (s *Server) connectWith(ctx context.Context, g Grant, auth, jauth []ssh.AuthMethod, seen *hostKeys) (*target, error) {
	var seenTarget, seenJump *string
	if seen != nil {
		seenTarget, seenJump = &seen.target, &seen.jump
	}
	nc, jc, err := s.dialTargetWith(ctx, g, jauth, seenJump)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	tc, err := s.open(ctx, g, hop{addr: addr, user: g.Username, auth: auth, trusted: g.HostKey, mismatch: errHostKey, seen: seenTarget}, nc)
	if err != nil {
		if jc != nil {
			_ = jc.Close()
		}
		return nil, err
	}
	if jc != nil {
		// The jump connection lives as long as the target's.
		go func() {
			_ = tc.Wait()
			_ = jc.Close()
		}()
	}
	return &target{Client: tc}, nil
}

// dialTarget opens a TCP connection to the grant's address and port,
// directly, through the zone's site connector (ADR-0042) or through its
// jump host (ADR-0040). jc is the jump host's connection, nil without one:
// the caller closes it once done with the target.
func (s *Server) dialTarget(ctx context.Context, g Grant) (nc net.Conn, jc *ssh.Client, err error) {
	return s.dialTargetWith(ctx, g, nil, nil)
}

// dialTargetWith is dialTarget with the jump host's auth methods given
// (nil: its credential is unwrapped) and, when seen is not nil, the jump
// host's key recorded once accepted.
func (s *Server) dialTargetWith(ctx context.Context, g Grant, jauth []ssh.AuthMethod, seen *string) (nc net.Conn, jc *ssh.Client, err error) {
	dctx, cancel := context.WithTimeout(ctx, s.dialTimeout())
	defer cancel()
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dial := s.Dial
	if dial == nil {
		// Refuses what is never a target (ADR-0119): the gateway's own
		// loopback, link-local addresses, the stack's own services.
		dial = targetguard.DialContext
	}
	if cn := g.Connector; cn != nil {
		// Through a link the zone's connector opened (ADR-0042): the
		// connector dials the target at its site.
		if s.Connectors == nil {
			return nil, nil, ErrNoLink
		}
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return s.Connectors.Dial(ctx, cn.ID, addr)
		}
	}
	if j := g.Jump; j != nil {
		if jauth == nil {
			if jauth, err = s.authMethods(ctx, j.CredentialType, j.Credential, secretPath(g.OrgID, j.AccountID, j.CredentialTemplate), j.SSHCertificate, j.Username); err != nil {
				return nil, nil, fmt.Errorf("jump host: %w", err)
			}
		}
		jaddr := net.JoinHostPort(j.Address, strconv.Itoa(j.Port))
		jnc, err := dial(dctx, "tcp", jaddr)
		if err != nil {
			return nil, nil, fmt.Errorf("dial jump host %s: %w", jaddr, err)
		}
		if jc, err = s.open(ctx, g, hop{addr: jaddr, user: j.Username, auth: jauth, trusted: j.HostKey, jump: true, mismatch: errJumpHostKey, seen: seen}, jnc); err != nil {
			return nil, nil, fmt.Errorf("jump host: %w", err)
		}
		dial = jc.DialContext
		cancel()
		dctx, cancel = context.WithTimeout(ctx, s.dialTimeout())
		defer cancel()
	}
	nc, err = dial(dctx, "tcp", addr)
	if err != nil {
		if jc != nil {
			_ = jc.Close()
		}
		return nil, nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	return nc, jc, nil
}

// attemptTimeout bounds one sign-in attempt (default 2 minutes).
func (s *Server) attemptTimeout() time.Duration {
	if s.signInAttempt > 0 {
		return s.signInAttempt
	}
	return 2 * time.Minute
}

func (s *Server) dialTimeout() time.Duration {
	if s.DialTimeout > 0 {
		return s.DialTimeout
	}
	return 10 * time.Second
}

// allowed lists the session requests relayed from the user to the target.
var allowed = map[string]bool{
	"pty-req": true, "shell": true, "exec": true, "window-change": true,
	"signal": true, "break": true, "keepalive@openssh.com": true,
}

// needsConnect lists the session requests that run something on the
// target: they need the "connect" action.
var needsConnect = map[string]bool{"pty-req": true, "shell": true, "exec": true}

// sessionPolicy is what a session channel may do.
type sessionPolicy struct {
	// connect allows terminals, shells and commands.
	connect bool
	// sftp builds the relay of an SFTP channel; nil when the connection
	// may neither download nor upload.
	sftp func(toClient, toServer io.Writer) *sftpRelay
	// commands follows what the channel runs (EP-SSH-06); nil: nothing.
	commands *commandLog
	// shellOnly refuses commands and subsystems: a Telnet target runs a
	// shell only (ADR-0074).
	shellOnly bool
	// menu: the terminal menu opened the session (ADR-0161), whose client
	// does not see that the target refused the shell: the channel ends then.
	menu bool
	log  *slog.Logger
}

// relaySession relays one session channel between the user and the target.
// When rec is not nil, what the terminal displays is recorded; a recording
// error ends the channel. Without connect, no shell or command runs; an
// SFTP subsystem goes through the SFTP relay, which checks every request.
//
// Data flows only once the target has started a shell, a command or SFTP:
// until then what the user sends waits in the channel, so that nothing
// reaches an SFTP server unchecked.
func relaySession(nch ssh.NewChannel, tc shellConn, rec ChannelRecording, pol sessionPolicy) {
	tch, treqs, err := tc.OpenChannel("session", nil)
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, "the target refused the session")
		return
	}
	cch, creqs, err := nch.Accept()
	if err != nil {
		_ = tch.Close()
		return
	}
	if pol.commands != nil {
		pol.commands.notify = func(msg string) { _, _ = io.WriteString(cch, msg) }
		// What an exec waits for goes to stderr, apart from its output.
		pol.commands.notifyExec = func(msg string) { _, _ = io.WriteString(cch.Stderr(), msg) }
	}
	var (
		once    sync.Once
		started = make(chan struct{})
		relay   *sftpRelay // set before started is closed
		running bool
	)
	begin := func(r *sftpRelay, run bool) {
		once.Do(func() { relay, running = r, run; close(started) })
	}
	targetGone := make(chan struct{})
	waitStart := func() {
		select {
		case <-started:
		case <-targetGone:
			begin(nil, false)
		}
		<-started
	}
	log := pol.log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	var wg sync.WaitGroup
	wg.Add(3)
	// A request is answered before the user's channel closes: a target that
	// runs a command and exits at once must not leave the user's "exec"
	// without its reply.
	var forwarding sync.Mutex
	go func() { // user -> target requests
		begun := false
		for r := range creqs {
			if pol.shellOnly && (r.Type == "subsystem" || r.Type == "exec") {
				_ = r.Reply(false, nil)
				continue
			}
			if r.Type == "subsystem" {
				var p struct{ Name string }
				if begun || pol.sftp == nil || ssh.Unmarshal(r.Payload, &p) != nil || p.Name != "sftp" {
					_ = r.Reply(false, nil)
					continue
				}
				forwarding.Lock()
				ok, err := tch.SendRequest(r.Type, true, r.Payload)
				if ok && err == nil {
					begun = true
					begin(pol.sftp(cch, tch), true)
				}
				_ = r.Reply(ok && err == nil, nil)
				forwarding.Unlock()
				continue
			}
			if !allowed[r.Type] || (needsConnect[r.Type] && !pol.connect) || (begun && needsConnect[r.Type]) {
				_ = r.Reply(false, nil)
				continue
			}
			if rec != nil {
				if err := recordRequest(rec, r.Type, r.Payload); err != nil {
					_ = r.Reply(false, nil)
					_ = tch.Close()
					continue
				}
			}
			if r.Type == "shell" && pol.commands.RefusesShellWithoutTerminal() {
				// Its commands could not be checked.
				refuseRun(r, cch, &forwarding, msgShellNoTerminal)
				begun = true
				begin(nil, false)
				_ = tch.Close()
				continue
			}
			if pol.commands != nil {
				if err := followRequest(pol.commands, r.Type, r.Payload); err != nil {
					var denied *deniedError
					if errors.As(err, &denied) {
						log.Info("command refused by a policy", "policy", denied.policy)
						refuseRun(r, cch, &forwarding, denied.Error())
						begun = true
						begin(nil, false)
						_ = tch.Close()
						continue
					}
					log.Error("command record failed: channel ended", "error", err.Error())
					_ = r.Reply(false, nil)
					_ = tch.Close()
					continue
				}
			}
			forwarding.Lock()
			// A shell or command starts the data flow only once the target
			// accepted it, so ask for its answer even when the user does
			// not: without one, SendRequest reports false.
			wantReply := r.WantReply || r.Type == "shell" || r.Type == "exec"
			ok, err := tch.SendRequest(r.Type, wantReply, r.Payload)
			if err != nil {
				ok = false
			}
			if ok && (r.Type == "shell" || r.Type == "exec") {
				begun = true
				begin(nil, true)
			}
			if ok && r.Type == "shell" {
				// Invitees with control type in a shell too (ADR-0037).
				takeInput(rec, func(guest string, p []byte, may func() bool) error {
					if pol.commands == nil {
						if !may() {
							return errControlWithdrawn
						}
						_, err := tch.Write(p)
						return err
					}
					return pol.commands.TypedBy(tch, p, guest, may)
				})
			}
			if r.WantReply {
				_ = r.Reply(ok, nil)
			}
			forwarding.Unlock()
			if !ok && r.Type == "shell" && pol.menu {
				_ = tch.Close()
			}
		}
		begin(nil, false)
		_ = tch.Close()
	}()
	go func() { // target -> user requests (exit-status, exit-signal, eow)
		defer wg.Done()
		defer close(targetGone)
		for r := range treqs {
			if r.Type == "exit-status" && pol.commands != nil {
				var p struct{ Status uint32 }
				if ssh.Unmarshal(r.Payload, &p) == nil {
					if err := pol.commands.Exit(p.Status); err != nil {
						log.Warn("could not record the exit status of the command", "error", err.Error())
					}
				}
			}
			ok, _ := cch.SendRequest(r.Type, r.WantReply, r.Payload)
			if r.WantReply {
				_ = r.Reply(ok, nil)
			}
		}
	}()
	go func() { // user -> target data
		waitStart()
		switch {
		case relay != nil:
			if err := relay.FromClient(cch); err != nil {
				log.Error("sftp channel ended", "error", err.Error())
				_ = tch.Close()
			}
		case running && pol.commands != nil:
			if _, err := io.Copy(typed{dst: tch, log: pol.commands}, cch); errors.Is(err, errCommandReport) {
				// The line was not run (ADR-0097); the target's side ends
				// at once, without an end of input that a shell could take
				// as the end of the line.
				log.Error("command record failed: channel ended", "error", err.Error())
				_ = tch.Close()
				_ = cch.Close()
				return
			}
		case running:
			_, _ = io.Copy(tch, cch)
		}
		_ = tch.CloseWrite()
	}()
	output := func(dst io.Writer, src io.Reader, stdout bool) {
		defer wg.Done()
		waitStart()
		if relay != nil && stdout {
			if err := relay.FromServer(src); err != nil {
				log.Error("sftp channel ended", "error", err.Error())
				_ = tch.Close()
			}
			return
		}
		if relay != nil {
			_, _ = io.Copy(dst, src)
			return
		}
		if rec != nil {
			dst = &recorded{dst: dst, rec: rec}
		}
		if stdout && pol.commands != nil {
			dst = displayed{dst: dst, log: pol.commands}
		}
		_, err := io.Copy(dst, src)
		if errors.Is(err, errRecordingWrite) || errors.Is(err, errCommandReport) {
			// Nothing more runs unrecorded: the target's side ends too.
			if errors.Is(err, errCommandReport) {
				log.Error("command record failed: channel ended", "error", err.Error())
			}
			_ = tch.Close()
		}
	}
	go output(cch, tch, true)
	go output(cch.Stderr(), tch.Stderr(), false)
	wg.Wait()
	if relay != nil {
		relay.End()
	}
	forwarding.Lock()
	defer forwarding.Unlock()
	_ = cch.CloseWrite()
	_ = cch.Close()
}

// refuseRun answers a shell or a command that will not run: the user
// sees why on stderr, and an exit status of 126 (not executable).
func refuseRun(r *ssh.Request, cch ssh.Channel, forwarding *sync.Mutex, msg string) {
	forwarding.Lock()
	defer forwarding.Unlock()
	if r.WantReply {
		_ = r.Reply(true, nil)
	}
	_, _ = io.WriteString(cch.Stderr(), msg+"\r\n")
	_, _ = cch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{126}))
}

var errRecordingWrite = errors.New("session recording failed")

// recorded records what it passes on to the user, before passing it on.
type recorded struct {
	dst io.Writer
	rec ChannelRecording
}

func (w *recorded) Write(p []byte) (int, error) {
	if err := w.rec.Output(p); err != nil {
		return 0, fmt.Errorf("%w: %w", errRecordingWrite, err)
	}
	return w.dst.Write(p)
}

// recordRequest records the terminal size and the start of the shell or
// command. Malformed payloads are left to the target to refuse.
func recordRequest(rec ChannelRecording, typ string, payload []byte) error {
	switch typ {
	case "pty-req":
		var p struct {
			Term          string
			Cols, Rows    uint32
			Width, Height uint32
			Modes         string
		}
		if ssh.Unmarshal(payload, &p) == nil {
			rec.Size(clampSize(p.Cols), clampSize(p.Rows))
		}
	case "window-change":
		var p struct{ Cols, Rows, Width, Height uint32 }
		if ssh.Unmarshal(payload, &p) == nil && p.Cols > 0 && p.Rows > 0 {
			return rec.Resize(clampSize(p.Cols), clampSize(p.Rows))
		}
	case "shell":
		return rec.Start("")
	case "exec":
		var p struct{ Command string }
		if ssh.Unmarshal(payload, &p) == nil {
			return rec.Start(p.Command)
		}
		return rec.Start("")
	}
	return nil
}

// followRequest tells the command log about a terminal, a resize or the
// channel's command; the command is reported before it runs.
func followRequest(l *commandLog, typ string, payload []byte) error {
	switch typ {
	case "pty-req":
		var p struct {
			Term          string
			Cols, Rows    uint32
			Width, Height uint32
			Modes         string
		}
		if ssh.Unmarshal(payload, &p) == nil {
			l.Terminal(p.Cols)
		}
	case "window-change":
		var p struct{ Cols, Rows, Width, Height uint32 }
		if ssh.Unmarshal(payload, &p) == nil {
			l.Resize(p.Cols)
		}
	case "exec":
		var p struct{ Command string }
		if ssh.Unmarshal(payload, &p) == nil {
			return l.Exec(p.Command)
		}
	}
	return nil
}

// clampSize keeps a terminal dimension in a sane range for the recording.
func clampSize(n uint32) int {
	return int(min(n, 10000))
}
