// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fakeCP is the control plane: alice (password "alice-pw", code
// "123456") may use root on web-01.
type fakeCP struct {
	mu    sync.Mutex
	calls []string
	// rdpTrusted is the trusted RDP certificate fingerprint ("" before the
	// first desktop).
	rdpTrusted string
	// webTrusted is the trusted public key of a web asset (ADR-0125).
	webTrusted string
	// relayOK is the access relay through which sign-in is accepted;
	// through any other, it is refused.
	relayOK  string
	grant    Grant
	trusted  string // host key known to the control plane
	mismatch bool
	// jumpTrusted and jumpMismatch are the same for the jump host.
	jumpTrusted  string
	jumpMismatch bool
	ended        chan string
	// heartbeat answers the gateway's heartbeats (nil: keep going).
	heartbeat  func() (bool, error)
	heartbeats int
	recordings []RecordingReport
	// recordingErrors fail the next recording reports.
	recordingErrors int
	reportCalls     int
	transfers       []TransferItem
	// transferErrors fails every transfer report while true.
	transferErrors bool
	commands       []CommandItem
	// commandErrors fails every command report while true.
	commandErrors bool
	redeemed      bool // the terminal ticket was used
	// signInReview holds the sign-in for a review that ends so
	// (ADR-0137); "" holds nothing.
	signInReview string
	// confirm holds the connection for a confirmation that ends so
	// (ADR-0138); confirmed is set once it was approved.
	confirm   string
	confirmed bool
	// userKey is alice's SSH key, and keyState the state of the session it
	// opens (ADR-0161); targets is what the menu lists.
	userKey  ssh.PublicKey
	keyState string
	targets  []TargetItem
	// expired: the session of the menu is over.
	expired bool
}

func (f *fakeCP) CheckKey(_ context.Context, username string, key ssh.PublicKey, _, _ string) error {
	f.record("key-check:" + username)
	if username != "alice" || f.userKey == nil || !bytes.Equal(key.Marshal(), f.userKey.Marshal()) {
		return &APIError{Status: 401, Code: "INVALID_CREDENTIALS"}
	}
	return nil
}

func (f *fakeCP) LoginKey(ctx context.Context, username string, key ssh.PublicKey, client, relay string) (Session, error) {
	f.record("key-login:" + username)
	if err := f.CheckKey(ctx, username, key, client, relay); err != nil {
		return Session{}, err
	}
	switch f.keyState {
	case "enroll":
		return Session{}, &APIError{Status: 403, Code: "MFA_ENROLL_REQUIRED"}
	case "sso":
		return Session{}, &APIError{Status: 403, Code: "SSO_REQUIRED"}
	case "verify":
		return Session{Token: "partial", MFAState: "verify", Username: "alice"}, nil
	}
	return Session{Token: "full", MFAState: f.keyState, Username: "alice"}, nil
}

func (f *fakeCP) Targets(_ context.Context, session, _, _ string) (TargetList, error) {
	f.record("targets")
	f.mu.Lock()
	defer f.mu.Unlock()
	if session != "full" || f.expired {
		return TargetList{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	return TargetList{Items: f.targets}, nil
}

func (f *fakeCP) InUse(context.Context, string, string, string) error { return nil }

func (f *fakeCP) Commands(_ context.Context, _ Grant, items []CommandItem) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commandErrors {
		return &APIError{Status: 503, Code: "UNAVAILABLE"}
	}
	f.commands = append(f.commands, items...)
	return nil
}

func (f *fakeCP) Commanded() []CommandItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]CommandItem(nil), f.commands...)
}

func (f *fakeCP) Transfers(_ context.Context, _ Grant, items []TransferItem) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.transferErrors {
		return &APIError{Status: 503, Code: "UNAVAILABLE"}
	}
	f.transfers = append(f.transfers, items...)
	return nil
}

// Reported lists the reports of ended file operations.
func (f *fakeCP) Reported() []TransferItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []TransferItem
	for _, it := range f.transfers {
		if it.Outcome != outcomeStarted {
			out = append(out, it)
		}
	}
	return out
}

// Started lists the reports made before requests reached the target.
func (f *fakeCP) Started() []TransferItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []TransferItem
	for _, it := range f.transfers {
		if it.Outcome == outcomeStarted {
			out = append(out, it)
		}
	}
	return out
}

func (f *fakeCP) Recording(_ context.Context, _ Grant, r RecordingReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reportCalls++
	if f.recordingErrors > 0 {
		f.recordingErrors--
		return &APIError{Status: 503, Code: "UNAVAILABLE"}
	}
	f.recordings = append(f.recordings, r)
	return nil
}

func (f *fakeCP) Recordings() []RecordingReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RecordingReport(nil), f.recordings...)
}

func (f *fakeCP) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeCP) Calls() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

func (f *fakeCP) Login(_ context.Context, username, password, client, relay string) (Session, error) {
	if relay != "" {
		f.record("login:" + username + "@" + client + " via " + relay)
		if relay != f.relayOK {
			return Session{}, &APIError{Status: 403, Code: "RELAY_REFUSED"}
		}
	} else {
		f.record("login:" + username + "@" + client)
	}
	if username != "alice" || password != "alice-pw" {
		return Session{}, &APIError{Status: 401, Code: "INVALID_CREDENTIALS"}
	}
	return Session{Token: "partial", MFAState: "verify", Username: "alice"}, nil
}

func (f *fakeCP) SecondFactor(ctx context.Context, session, code, _ string) (Session, error) {
	f.record("mfa")
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	if session != "partial" || code != "123456" {
		return Session{}, &APIError{Status: 401, Code: "INVALID_CODE"}
	}
	if f.signInReview != "" {
		return Session{Token: "full", MFAState: "approval", Username: "alice"}, nil
	}
	return Session{Token: "full", MFAState: "complete", Username: "alice"}, nil
}

func (f *fakeCP) SignInWait(_ context.Context, session string, _ time.Duration) (SignInState, error) {
	f.record("sign-in-wait:" + session)
	switch f.signInReview {
	case reviewApproved:
		return SignInState{MFAState: "complete", Status: reviewApproved, Reviewer: "bob"}, nil
	case reviewDenied:
		return SignInState{MFAState: "approval", Status: reviewDenied, Reviewer: "bob", Comment: "not today"}, nil
	}
	return SignInState{MFAState: "approval", Status: reviewExpired}, nil
}

func (f *fakeCP) Logout(ctx context.Context, session string) error {
	if err := ctx.Err(); err != nil {
		return err // a real request would not reach the control plane
	}
	f.record("logout:" + session)
	return nil
}

func (f *fakeCP) Authorize(_ context.Context, session string, t Target, _ string) (Grant, error) {
	if t.Relay != "" {
		f.record("authorize:" + t.Account + "@" + t.Asset + " via " + t.Relay)
	} else {
		f.record("authorize:" + t.Account + "@" + t.Asset)
	}
	f.mu.Lock()
	expired := f.expired
	f.mu.Unlock()
	if session != "full" || expired {
		return Grant{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	if t.Account != "root" || t.Asset != "web-01" {
		return Grant{}, &APIError{Status: 403, Code: "ACCESS_DENIED", Reason: "no_matching_policy"}
	}
	f.mu.Lock()
	held := f.confirm != "" && !f.confirmed
	f.mu.Unlock()
	if held {
		return Grant{}, &APIError{Status: 409, Code: codeConfirmationRequired, ReviewID: "rv-1", OrgID: "org-1"}
	}
	return f.grant, nil
}

func (f *fakeCP) ConfirmationWait(_ context.Context, session, org, review string, _ time.Duration) (ConfirmationState, error) {
	f.record("confirmation-wait:" + session + " " + org + " " + review)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.confirm {
	case reviewApproved:
		f.confirmed = true
		return ConfirmationState{Status: reviewApproved, Reviewer: "bob"}, nil
	case reviewDenied:
		return ConfirmationState{Status: reviewDenied, Reviewer: "bob", Comment: "not now"}, nil
	case reviewPending:
		time.Sleep(20 * time.Millisecond)
		return ConfirmationState{Status: reviewPending}, nil
	}
	return ConfirmationState{Status: reviewExpired}, nil
}

// Terminal redeems "ticket-ok" once; any other ticket is refused. It
// records the relay the browser came through.
func (f *fakeCP) Terminal(_ context.Context, ticket, relay string) (Grant, error) {
	if relay != "" {
		f.record("terminal via " + relay)
	} else {
		f.record("terminal")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if (ticket != "ticket-ok" && ticket != nativeTicket) || f.redeemed {
		return Grant{}, &APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	f.redeemed = true
	return f.grant, nil
}

func (f *fakeCP) HostKey(_ context.Context, _ Grant, key string, jump bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if jump {
		f.calls = append(f.calls, "jump-host-key")
		if f.jumpMismatch || (f.jumpTrusted != "" && f.jumpTrusted != key) {
			return &APIError{Status: 409, Code: "HOST_KEY_MISMATCH"}
		}
		f.jumpTrusted = key
		return nil
	}
	f.calls = append(f.calls, "host-key")
	if f.mismatch || (f.trusted != "" && f.trusted != key) {
		return &APIError{Status: 409, Code: "HOST_KEY_MISMATCH"}
	}
	f.trusted = key
	return nil
}

func (f *fakeCP) WebCertificate(_ context.Context, _ Grant, fingerprint string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "web-certificate")
	if f.webTrusted != "" && f.webTrusted != fingerprint {
		return &APIError{Status: 409, Code: "CERTIFICATE_MISMATCH"}
	}
	f.webTrusted = fingerprint
	return nil
}

func (f *fakeCP) RDPCertificate(_ context.Context, _ Grant, fingerprint string, _ [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "rdp-certificate")
	if f.rdpTrusted != "" && f.rdpTrusted != fingerprint {
		return &APIError{Status: 409, Code: "CERTIFICATE_MISMATCH"}
	}
	f.rdpTrusted = fingerprint
	return nil
}

func (f *fakeCP) Start(context.Context, Grant) error {
	f.record("start")
	return nil
}

func (f *fakeCP) End(_ context.Context, _ Grant, failed bool, reason string) error {
	if failed {
		reason = "failed:" + reason
	}
	f.record("end:" + reason)
	f.ended <- reason
	return nil
}

func (f *fakeCP) Heartbeat(ctx context.Context, _ Grant) (bool, error) {
	f.mu.Lock()
	f.heartbeats++
	hb := f.heartbeat
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if hb == nil {
		return false, nil
	}
	return hb()
}

func (f *fakeCP) Heartbeats() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeats
}

// fakeVault unwraps each token once.
type fakeVault struct {
	mu   sync.Mutex
	used map[string]bool
}

func (v *fakeVault) UnwrapKV(_ context.Context, w openbao.WrappedSecret) (map[string]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.used[w.Token] {
		return nil, openbao.ErrWrapInvalid
	}
	v.used[w.Token] = true
	return map[string]string{"password": "root-pw"}, nil
}

// targetServer is an SSH server that accepts root/root-pw and answers
// "exec" with the command on stdout, "warn" on stderr and exit status 3;
// a shell echoes its input.
func targetServer(t *testing.T, key ssh.Signer) string {
	t.Helper()
	return targetWithFiles(t, key, sftp.InMemHandler())
}

// targetWithFiles is targetServer with files, shared by its SFTP channels.
func targetWithFiles(t *testing.T, key ssh.Signer, files sftp.Handlers) string {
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
							switch r.Type {
							case "exec":
								var cmd struct{ Command string }
								_ = ssh.Unmarshal(r.Payload, &cmd)
								_ = r.Reply(true, nil)
								_, _ = io.WriteString(ch, "ran: "+cmd.Command)
								_, _ = io.WriteString(ch.Stderr(), "warn")
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{3}))
								_ = ch.Close()
							case "subsystem":
								var sub struct{ Name string }
								_ = ssh.Unmarshal(r.Payload, &sub)
								if sub.Name != "sftp" {
									_ = r.Reply(false, nil)
									continue
								}
								_ = r.Reply(true, nil)
								go func() {
									_ = sftp.NewRequestServer(ch, files).Serve()
									_ = ch.Close()
								}()
							case "pty-req":
								_ = r.Reply(true, nil)
							case "shell":
								_ = r.Reply(true, nil)
								go func() {
									// Echoes until the end of input or Ctrl-D.
									b := make([]byte, 4096)
									for {
										n, err := ch.Read(b)
										i := bytes.IndexByte(b[:n], 4)
										if i >= 0 {
											n = i
										}
										_, _ = ch.Write(b[:n])
										if err != nil || i >= 0 {
											break
										}
									}
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									_ = ch.Close()
								}()
							default:
								_ = r.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

type gateway struct {
	addr string
	key  ssh.PublicKey
	cp   *fakeCP
	stop func() // stops the gateway and waits for it
}

func startGateway(t *testing.T, grant Grant, opts ...func(*Server)) *gateway {
	t.Helper()
	hk := signer(t)
	cp := &fakeCP{grant: grant, ended: make(chan string, 10)}
	s := &Server{CP: cp, Vault: &fakeVault{used: map[string]bool{}}, HostKey: hk,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second}
	for _, o := range opts {
		o(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.Serve(ctx, ln)
		close(done)
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return &gateway{addr: ln.Addr().String(), key: hk.PublicKey(), cp: cp, stop: stop}
}

// dial signs in as login with password and code; shown collects what the
// gateway displayed.
func (g *gateway) dial(login, password, code string, shown *strings.Builder) (*ssh.Client, error) {
	return ssh.Dial("tcp", g.addr, &ssh.ClientConfig{
		User: login,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, instruction string, qs []string, _ []bool) ([]string, error) {
			if shown != nil {
				shown.WriteString(instruction)
			}
			out := make([]string, len(qs))
			for i, q := range qs {
				if strings.HasPrefix(q, "Password") {
					out[i] = password
				} else {
					out[i] = code
				}
			}
			return out, nil
		})},
		HostKeyCallback: ssh.FixedHostKey(g.key),
		Timeout:         5 * time.Second,
	})
}

func grantFor(t *testing.T, addr string) Grant {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return Grant{ID: "c1", OrgID: "o1", AccountID: "a1", AssetName: "web-01", Address: host, Port: p, Username: "root",
		CredentialType: "password", Credential: openbao.WrappedSecret{Token: "s.w", Path: "orgs/o1/accounts/a1", Version: 1},
		Actions: []string{"connect"}, ExpiresAt: time.Now().Add(time.Hour)}
}

func waitEnd(t *testing.T, cp *fakeCP) string {
	t.Helper()
	select {
	case r := <-cp.ended:
		return r
	case <-time.After(10 * time.Second):
		t.Fatalf("connection not ended: %s", cp.Calls())
		return ""
	}
}

// Without the connect action no shell or command runs, not even with a
// terminal.
func TestNoShellWithoutConnect(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Actions = []string{"download"}
	g := startGateway(t, gr)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Run("uptime"); err == nil {
		t.Fatal("command ran without connect")
	}
	sh, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("terminal allowed without connect")
	}
	if err := sh.Shell(); err == nil {
		t.Fatal("shell allowed without connect")
	}
}

func TestRelaysCommandsToTheTarget(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	err = sess.Run("uptime")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("exit: %v", err)
	}
	if out.String() != "ran: uptime" || errOut.String() != "warn" {
		t.Fatalf("stdout %q stderr %q", out.String(), errOut.String())
	}

	// A shell with a terminal.
	sh, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	sh.Stdin = strings.NewReader("hello\n")
	var echoed bytes.Buffer
	sh.Stdout = &echoed
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := sh.Wait(); err != nil || echoed.String() != "hello\n" {
		t.Fatalf("shell: %v %q", err, echoed.String())
	}

	// Nothing but sessions: no port forwarding, no subsystem.
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("port forwarding allowed")
	}
	sub, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.RequestSubsystem("sftp"); err == nil {
		t.Error("subsystem allowed")
	}
	_ = c.Close()

	if r := waitEnd(t, g.cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
	want := "login:alice@127.0.0.1,mfa,authorize:root@web-01,host-key,start,end:client_disconnected,logout:full"
	waitCalls(t, g.cp, "logout:full")
	if got := g.cp.Calls(); got != want {
		t.Fatalf("calls\n got %s\nwant %s", got, want)
	}

	// Second connection: the known host key is compared locally, a fresh
	// wrapped credential is needed (the first one was used).
	g.cp.grant.HostKey = g.cp.trusted
	g.cp.grant.Credential.Token = "s.w2"
	c, err = g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := mustSession(t, c).Output("id"); err == nil || string(out) != "ran: id" {
		t.Fatalf("second connection: %q %v", out, err)
	}
	_ = c.Close()
	waitEnd(t, g.cp)
	if strings.Count(g.cp.Calls(), "host-key") != 1 {
		t.Fatalf("host key asked again: %s", g.cp.Calls())
	}
}

// waitCalls waits until the control plane received a call containing s.
func waitCalls(t *testing.T, cp *fakeCP, s string) {
	t.Helper()
	for range 100 {
		if strings.Contains(cp.Calls(), s) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no %q in %s", s, cp.Calls())
}

func mustSession(t *testing.T, c *ssh.Client) *ssh.Session {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRefusals(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	var shown strings.Builder
	if _, err := g.dial("alice#", "alice-pw", "123456", &shown); err == nil {
		t.Fatal("malformed login accepted")
	}
	if !strings.Contains(shown.String(), "<user>#<account>@<asset>") {
		t.Errorf("usage not shown: %q", shown.String())
	}
	if _, err := g.dial("alice#root@web-01", "wrong", "123456", nil); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := g.dial("alice#root@web-01", "alice-pw", "000000", nil); err == nil {
		t.Fatal("wrong code accepted")
	}
	shown.Reset()
	if _, err := g.dial("alice#root@db-01", "alice-pw", "123456", &shown); err == nil {
		t.Fatal("denied target accepted")
	}
	if !strings.Contains(shown.String(), msgDenied) || strings.Contains(shown.String(), "no_matching_policy") {
		t.Errorf("denial shown as %q", shown.String())
	}
	if strings.Contains(g.cp.Calls(), "start") || strings.Contains(g.cp.Calls(), "host-key") {
		t.Fatalf("a refused sign-in reached the target: %s", g.cp.Calls())
	}
	// Every session opened for a refused attempt was revoked.
	if !strings.Contains(g.cp.Calls(), "logout:full") || !strings.Contains(g.cp.Calls(), "logout:partial") {
		t.Fatalf("sessions not revoked: %s", g.cp.Calls())
	}
}

// An attempt that runs out of time while the user types the code still
// revokes the session it opened.
func TestSlowAttemptStillRevokesItsSession(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), func(s *Server) { s.signInAttempt = 200 * time.Millisecond })
	_, err := ssh.Dial("tcp", g.addr, &ssh.ClientConfig{
		User: "alice#root@web-01",
		Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			if len(qs) == 1 && strings.HasPrefix(qs[0], "Password") {
				return []string{"alice-pw"}, nil
			}
			if len(qs) == 1 {
				time.Sleep(400 * time.Millisecond) // past the attempt deadline
				return []string{"123456"}, nil
			}
			return nil, nil
		}), 1)},
		HostKeyCallback: ssh.FixedHostKey(g.key),
		Timeout:         5 * time.Second,
	})
	if err == nil {
		t.Fatal("a sign-in past its deadline was accepted")
	}
	waitCalls(t, g.cp, "logout:partial")
}

// A gateway that stops while a user is at the code prompt interrupts the
// sign-in and revokes its session before it returns.
func TestShutdownDuringSignInRevokesTheSession(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	atCode := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		_, _ = ssh.Dial("tcp", g.addr, &ssh.ClientConfig{
			User: "alice#root@web-01",
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				if len(qs) == 1 && strings.HasPrefix(qs[0], "Password") {
					return []string{"alice-pw"}, nil
				}
				if len(qs) == 1 {
					close(atCode)
					<-release // the user never answers
					return []string{"123456"}, nil
				}
				return nil, nil
			})},
			HostKeyCallback: ssh.FixedHostKey(g.key),
			Timeout:         5 * time.Second,
		})
	}()
	<-atCode
	stopped := make(chan struct{})
	go func() {
		g.stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the gateway waited for the sign-in to finish")
	}
	if !strings.Contains(g.cp.Calls(), "logout:partial") {
		t.Fatalf("session not revoked: %s", g.cp.Calls())
	}
}

func TestHostKeyMismatchRefusesTheConnection(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	g.cp.mismatch = true
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	s := mustSession(t, c)
	s.Stderr = &errOut
	err = s.Run("id")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 1 || !strings.Contains(errOut.String(), "host key changed") {
		t.Fatalf("got %v %q", err, errOut.String())
	}
	if r := waitEnd(t, g.cp); r != "failed:host_key_mismatch" {
		t.Fatalf("end %q", r)
	}
	if strings.Contains(g.cp.Calls(), "start") {
		t.Fatal("started")
	}
}

func TestCredentialForAnotherAccountIsNotUsed(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Credential.Path = "orgs/o1/accounts/other"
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
}

// A shared secret of a reusable account is used only when the grant names
// that template (ADR-0028); a template path without it, or for another
// template, is refused before unwrapping.
func TestTemplateCredential(t *testing.T) {
	for _, tc := range []struct {
		name, path, template string
		ok                   bool
	}{
		{"named", "orgs/o1/templates/t1", "t1", true},
		{"not named", "orgs/o1/templates/t1", "", false},
		{"another template", "orgs/o1/templates/t2", "t1", false},
		{"the account's own while following", "orgs/o1/accounts/a1", "t1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gr := grantFor(t, targetServer(t, signer(t)))
			gr.Credential.Path, gr.CredentialTemplate = tc.path, tc.template
			g := startGateway(t, gr)
			c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
			if err != nil {
				t.Fatal(err)
			}
			// The target answers a command with exit status 3.
			var exit *ssh.ExitError
			err = mustSession(t, c).Run("id")
			if ran := errors.As(err, &exit) && exit.ExitStatus() == 3; ran != tc.ok {
				t.Fatalf("run: %v", err)
			}
			if !tc.ok {
				if r := waitEnd(t, g.cp); r != "failed:target_unavailable" {
					t.Fatalf("end %q", r)
				}
			}
		})
	}
}

func TestExpiredConnectionIsClosed(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.ExpiresAt = time.Now().Add(1500 * time.Millisecond)
	g := startGateway(t, gr)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := waitEnd(t, g.cp); r != "expired" {
		t.Fatalf("end %q", r)
	}
	if err := c.Wait(); err == nil {
		t.Log("closed")
	}
}

func withHeartbeat(d time.Duration) func(*Server) {
	return func(s *Server) { s.HeartbeatInterval = d }
}

func TestTerminatedConnectionIsClosed(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), withHeartbeat(50*time.Millisecond))
	var asked atomic.Bool
	g.cp.mu.Lock()
	g.cp.heartbeat = func() (bool, error) { return asked.Load(), nil }
	g.cp.mu.Unlock()
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Heartbeats flow while nobody asks for the end, and a transient error
	// does not close the connection.
	deadline := time.Now().Add(5 * time.Second)
	for g.cp.Heartbeats() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("no heartbeats")
		}
		time.Sleep(20 * time.Millisecond)
	}
	g.cp.mu.Lock()
	failing := 2
	g.cp.heartbeat = func() (bool, error) {
		if failing > 0 {
			failing--
			return false, errors.New("control plane unreachable")
		}
		return asked.Load(), nil
	}
	g.cp.mu.Unlock()
	for g.cp.Heartbeats() < 7 {
		if time.Now().After(deadline) {
			t.Fatal("heartbeats stopped")
		}
		time.Sleep(20 * time.Millisecond)
	}
	sess := mustSession(t, c)
	var out bytes.Buffer
	sess.Stdout = &out
	if _ = sess.Run("uptime"); out.String() != "ran: uptime" {
		t.Fatalf("before termination: %q", out.String())
	}
	asked.Store(true)
	if r := waitEnd(t, g.cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}
	waitCalls(t, g.cp, "logout:full")
	closed := make(chan struct{})
	go func() { _ = c.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the client connection stayed open")
	}
}

func TestConnectionEndedElsewhereIsClosed(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), withHeartbeat(50*time.Millisecond))
	g.cp.mu.Lock()
	g.cp.heartbeat = func() (bool, error) { return false, &APIError{Status: 409, Code: "CONNECTION_STATE"} }
	g.cp.mu.Unlock()
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if r := waitEnd(t, g.cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}
}

func TestParseLogin(t *testing.T) {
	for in, want := range map[string]Target{
		"alice#root@web-01":       {Account: "root", Asset: "web-01"},
		"alice#admin@corp@web-01": {Account: "admin@corp", Asset: "web-01"},
		"alice#root@web-01#acme":  {Account: "root", Asset: "web-01", Org: "acme"},
	} {
		if u, got, ok := ParseLogin(in); !ok || u != "alice" || got != want {
			t.Errorf("%q: %q %+v %v", in, u, got, ok)
		}
	}
	for _, bad := range []string{"alice", "#root@x", "alice#root", "alice#root@", "alice#@x", "alice#root@x#"} {
		if _, _, ok := ParseLogin(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A shell asked for without a reply still runs and its data flows: the
// gateway asks the target for its answer either way.
func TestShellWithoutWantReply(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if _, err := ch.SendRequest("shell", false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		b := make([]byte, 4)
		_, _ = io.ReadFull(ch, b)
		done <- string(b)
	}()
	select {
	case got := <-done:
		if got != "ping" {
			t.Fatalf("echo %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no data through a shell asked for without want-reply")
	}
}

// A control plane that stops answering heartbeats ends open connections
// once ControlPlaneLossLimit has passed; a shorter outage does not.
func TestControlPlaneLossLimit(t *testing.T) {
	withLimit := func(d time.Duration) func(*Server) {
		return func(s *Server) { s.HeartbeatInterval = 20 * time.Millisecond; s.ControlPlaneLossLimit = d }
	}
	unreachable := func() (bool, error) { return false, errors.New("control plane unreachable") }

	t.Run("outage longer than the limit", func(t *testing.T) {
		g := startGateway(t, grantFor(t, targetServer(t, signer(t))), withLimit(200*time.Millisecond))
		g.cp.mu.Lock()
		g.cp.heartbeat = unreachable
		g.cp.mu.Unlock()
		c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		start := time.Now()
		if r := waitEnd(t, g.cp); r != ReasonControlPlaneLost {
			t.Fatalf("end %q", r)
		}
		if since := time.Since(start); since < 150*time.Millisecond {
			t.Fatalf("ended after %v, before the limit", since)
		}
		closed := make(chan struct{})
		go func() { _ = c.Wait(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the client connection stayed open")
		}
	})

	t.Run("outage shorter than the limit", func(t *testing.T) {
		g := startGateway(t, grantFor(t, targetServer(t, signer(t))), withLimit(400*time.Millisecond))
		c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		// Two outages of about 150ms each, with answers in between: the
		// count restarts at each answer.
		for range 2 {
			g.cp.mu.Lock()
			g.cp.heartbeat = unreachable
			g.cp.mu.Unlock()
			time.Sleep(150 * time.Millisecond)
			g.cp.mu.Lock()
			g.cp.heartbeat = nil
			g.cp.mu.Unlock()
			n := g.cp.Heartbeats()
			deadline := time.Now().Add(5 * time.Second)
			for g.cp.Heartbeats() < n+2 {
				if time.Now().After(deadline) {
					t.Fatal("heartbeats stopped")
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		sess := mustSession(t, c)
		var out bytes.Buffer
		sess.Stdout = &out
		if _ = sess.Run("uptime"); out.String() != "ran: uptime" {
			t.Fatalf("after the outages: %q", out.String())
		}
	})
}

// A sign-in a rule holds for a reviewer (ADR-0137) goes on once approved,
// and ends, its session revoked, when denied or expired.
func TestSignInHeldForAReviewer(t *testing.T) {
	for _, c := range []struct {
		status, shown string
		ok            bool
	}{
		{reviewApproved, "Sign-in confirmed by bob.", true},
		{reviewDenied, "Sign-in refused by bob: not today", false},
		{reviewExpired, msgApprovalExpired, false},
	} {
		g := startGateway(t, grantFor(t, targetServer(t, signer(t))), func(s *Server) {})
		g.cp.signInReview = c.status
		var shown strings.Builder
		client, err := g.dial("alice#root@web-01", "alice-pw", "123456", &shown)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.status, err)
		}
		if client != nil {
			_ = client.Close()
		}
		if !strings.Contains(shown.String(), msgApprovalWait) || !strings.Contains(shown.String(), c.shown) {
			t.Errorf("%s: shown %q", c.status, shown.String())
		}
		if !c.ok {
			waitCalls(t, g.cp, "logout:full")
		}
	}
}

// TestConnectionHeldForAConfirmation: a connection an access policy holds
// for a reviewer (ADR-0138) waits, then opens once approved; denied or
// expired, it is refused with the reason.
func TestConnectionHeldForAConfirmation(t *testing.T) {
	for _, c := range []struct {
		status, shown string
		ok            bool
	}{
		{reviewApproved, "Connection confirmed by bob.", true},
		{reviewDenied, "Connection refused by bob: not now", false},
		{reviewExpired, msgConfirmExpired, false},
	} {
		g := startGateway(t, grantFor(t, targetServer(t, signer(t))), func(s *Server) {})
		g.cp.confirm = c.status
		var shown strings.Builder
		client, err := g.dial("alice#root@web-01", "alice-pw", "123456", &shown)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.status, err)
		}
		if client != nil {
			_ = client.Close()
		}
		if !strings.Contains(shown.String(), msgConfirmWait) || !strings.Contains(shown.String(), c.shown) {
			t.Errorf("%s: shown %q", c.status, shown.String())
		}
		waitCalls(t, g.cp, "confirmation-wait:full org-1 rv-1")
		if !c.ok {
			waitCalls(t, g.cp, "logout:full")
		}
	}
}
