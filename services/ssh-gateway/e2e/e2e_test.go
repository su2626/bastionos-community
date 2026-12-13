// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package e2e tests the SSH gateway of a running stack against a real
// OpenSSH server (EP-SSH-01). It runs only through scripts/ssh-e2e.sh,
// which starts the target and sets the environment; elsewhere it is skipped.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/ssh"
)

type env struct {
	api, gateway, adminCmd     string
	web                        string // the console, whose /terminal/ reaches the gateway
	targetHost                 string
	targetPort                 int
	targetUser, targetPassword string
	license                    string // body of PUT /system/license, when the stack accepts it
}

func loadEnv(t *testing.T) env {
	t.Helper()
	e := env{
		api:            os.Getenv("BASTION_E2E_API"),
		web:            os.Getenv("BASTION_E2E_WEB"),
		gateway:        os.Getenv("BASTION_E2E_SSH"),
		adminCmd:       os.Getenv("BASTION_E2E_ADMIN_CMD"),
		targetUser:     os.Getenv("E2E_TARGET_USER"),
		targetPassword: os.Getenv("E2E_TARGET_PASSWORD"),
		license:        os.Getenv("BASTION_E2E_LICENSE"),
	}
	if e.api == "" || e.gateway == "" || e.adminCmd == "" || e.targetUser == "" || e.targetPassword == "" {
		t.Skip("end-to-end test: run scripts/ssh-e2e.sh against a running stack")
	}
	host, port, err := net.SplitHostPort(os.Getenv("BASTION_E2E_TARGET"))
	if err != nil {
		t.Fatalf("BASTION_E2E_TARGET: %v", err)
	}
	e.targetHost = host
	if e.targetPort, err = strconv.Atoi(port); err != nil {
		t.Fatalf("BASTION_E2E_TARGET: %v", err)
	}
	return e
}

func random(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// setPassword runs the break-glass command of the control plane, which
// creates the user if needed and binds org_admin in the organization.
func (e env) setPassword(t *testing.T, username, org, password string) {
	t.Helper()
	cmd := exec.Command("sh", "-c", e.adminCmd+` --username "$1" --org "$2"`, "sh", username, org)
	cmd.Stdin = strings.NewReader(password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("admin set-password: %v\n%s", err, out)
	}
}

// authenticator produces codes of the user's TOTP app, never the same
// time step twice (the control plane refuses a replayed step).
type authenticator struct {
	secret string
	last   int64
}

func (a *authenticator) code(t *testing.T) string {
	t.Helper()
	// The control plane accepts the current step and its neighbours: a
	// code of the current or next step stays valid for at least 30 s.
	cur := time.Now().Unix() / 30
	step := max(cur, a.last+1)
	if step > cur+1 {
		time.Sleep(time.Until(time.Unix((step-1)*30, 0)) + time.Second)
	}
	a.last = step
	c, err := totp.GenerateCodeCustom(a.secret, time.Unix(step*30, 0),
		totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// console is a web console session: the cookie is kept by hand because
// it is Secure and the stack is reached over plain HTTP on localhost.
type console struct {
	t      *testing.T
	base   string
	cookie string
	csrf   string
	// client, when set, replaces http.DefaultClient (the console through
	// an access relay is reached over HTTPS with a development
	// certificate).
	client *http.Client
}

func (c *console) http() *http.Client {
	if c.client != nil {
		return c.client
	}
	return http.DefaultClient
}

type sessionInfo struct {
	MFAState string `json:"mfa_state"`
	CSRF     string `json:"csrf_token"`
	User     struct {
		ID string `json:"id"`
	} `json:"user"`
}

// enterpriseBuild is true when the stack runs the Enterprise build
// (BASTION_E2E_ENTERPRISE_BUILD=1): the Community build holds no
// implementation of live monitoring, of the audit export or of the remote
// gateways (ADR-0098, ADR-0111), and
// the test checks that it refuses them instead.
var enterpriseBuild = os.Getenv("BASTION_E2E_ENTERPRISE_BUILD") == "1"

// importLicense opens the Enterprise functions the test exercises
// (ADR-0098), with the license the script got from a development image.
// Without one the stack is Community, and those steps get EDITION_REQUIRED.
func (e env) importLicense(c *console) {
	if e.license == "" {
		return
	}
	c.call(http.MethodPut, "/system/license", json.RawMessage(e.license), http.StatusOK, nil)
}

// organization is the slug of the organization the test works in: its
// own in the Enterprise build; in Community, which cannot create one
// (ADR-0113), the installation's (main, migration 0082).
func (e env) organization(c *console, slug, name string) string {
	if !enterpriseBuild {
		c.call(http.MethodPost, "/orgs", map[string]string{"slug": slug, "display_name": name}, http.StatusForbidden, nil)
		return "main"
	}
	c.call(http.MethodPost, "/orgs", map[string]string{"slug": slug, "display_name": name}, http.StatusCreated, nil)
	return slug
}

func (c *console) call(method, path string, body any, want int, out any) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(c.t.Context(), method, c.base+"/api/v1"+path, r)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		c.t.Fatalf("%s %s: %d, want %d: %s", method, path, resp.StatusCode, want, data)
	}
	for _, ck := range resp.Cookies() {
		if strings.HasSuffix(ck.Name, "bastionos_session") {
			c.cookie = ck.Name + "=" + ck.Value
		}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, data)
		}
	}
}

// raw returns the body of a non-JSON answer.
func (c *console) raw(method, path string, want int) string {
	c.t.Helper()
	req, err := http.NewRequestWithContext(c.t.Context(), method, c.base+"/api/v1"+path, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Cookie", c.cookie)
	resp, err := c.http().Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		c.t.Fatalf("%s %s: %d, want %d: %v %s", method, path, resp.StatusCode, want, err, data)
	}
	return string(data)
}

func (c *console) login(username, password string) sessionInfo {
	c.t.Helper()
	c.cookie, c.csrf = "", ""
	var s sessionInfo
	c.call(http.MethodPost, "/auth/login", map[string]string{"username": username, "password": password}, http.StatusOK, &s)
	c.csrf = s.CSRF
	return s
}

type created struct {
	ID string `json:"id"`
}

func TestSSHThroughTheGateway(t *testing.T) {
	e := loadEnv(t)
	suffix := random(t, 4)
	admin, password := "e2e-"+suffix, "E2e-"+random(t, 16)
	orgSlug := "e2e-" + suffix

	// An installation administrator, who sets up an authenticator app.
	e.setPassword(t, admin, "system", password)
	c := &console{t: t, base: e.api}
	if s := c.login(admin, password); s.MFAState != "enroll" {
		t.Fatalf("administrator without an app: state %q", s.MFAState)
	}
	var enrol struct {
		Secret string `json:"secret"`
	}
	c.call(http.MethodPost, "/me/mfa/totp", nil, http.StatusCreated, &enrol)
	app := &authenticator{secret: enrol.Secret}
	var confirmed struct {
		RecoveryCodes []string    `json:"recovery_codes"`
		Session       sessionInfo `json:"session"`
	}
	c.call(http.MethodPost, "/me/mfa/totp/confirm", map[string]string{"code": app.code(t)}, http.StatusOK, &confirmed)
	c.csrf = confirmed.Session.CSRF
	if len(confirmed.RecoveryCodes) == 0 {
		t.Fatal("no recovery codes")
	}

	// An organization, of which the administrator becomes a member (the
	// command revokes the sessions: sign in again with a recovery code).
	e.importLicense(c)
	orgSlug = e.organization(c, orgSlug, "E2E "+suffix)
	e.setPassword(t, admin, orgSlug, password)
	s := c.login(admin, password)
	if s.MFAState != "verify" {
		t.Fatalf("state %q, want verify", s.MFAState)
	}
	var verified sessionInfo
	c.call(http.MethodPost, "/auth/mfa/verify", map[string]string{"code": confirmed.RecoveryCodes[0]}, http.StatusOK, &verified)
	c.csrf = verified.CSRF
	var orgs struct {
		Items []struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		} `json:"items"`
	}
	c.call(http.MethodGet, "/orgs", nil, http.StatusOK, &orgs)
	org := ""
	for _, o := range orgs.Items {
		if o.Slug == orgSlug {
			org = o.ID
		}
	}
	if org == "" {
		t.Fatalf("organization %s not listed", orgSlug)
	}

	// The target, its account and credential, and a policy for the user.
	base := "/orgs/" + org
	asset := "web-" + suffix
	var a, acct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": asset, "address": e.targetHost, "platform": "linux",
		"protocols": []map[string]any{{"name": "ssh", "port": e.targetPort}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
	var policy created
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{verified.User.ID}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, &policy)

	login := admin + "#" + e.targetUser + "@" + asset
	dialAt := func(addr, login, code string) (*ssh.Client, string, error) {
		var shown strings.Builder
		cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: login,
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, instruction string, qs []string, _ []bool) ([]string, error) {
				shown.WriteString(instruction)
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
			// The gateway's own host key is not under test here.
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
			Timeout:         20 * time.Second,
		})
		return cl, shown.String(), err
	}
	dial := func(login, code string) (*ssh.Client, string, error) { return dialAt(e.gateway, login, code) }
	run := func(cl *ssh.Client, cmd string) (string, string, error) {
		t.Helper()
		sess, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		var out, errOut bytes.Buffer
		sess.Stdout, sess.Stderr = &out, &errOut
		err = sess.Run(cmd)
		return out.String(), errOut.String(), err
	}

	// A command and its exit status, through the gateway, on OpenSSH.
	cl, shown, err := dial(login, app.code(t))
	if err != nil {
		t.Fatalf("sign-in through the gateway: %v (%q)", err, shown)
	}
	out, _, err := run(cl, "id -un")
	if err != nil || strings.TrimSpace(out) != e.targetUser {
		t.Fatalf("id -un: %q %v", out, err)
	}
	_, errOut, err := run(cl, "echo oops >&2; exit 3")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 3 || strings.TrimSpace(errOut) != "oops" {
		t.Fatalf("exit status: %v %q", err, errOut)
	}
	// Port forwarding is refused by the gateway, towards an endpoint the
	// target could reach (its own SSH port).
	fwd, err := cl.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.targetPort)))
	var refused *ssh.OpenChannelError
	if !errors.As(err, &refused) || refused.Reason != ssh.Prohibited {
		if fwd != nil {
			_ = fwd.Close()
		}
		t.Fatalf("port forwarding: %v, want the channel prohibited", err)
	}
	_ = cl.Close()

	// The host key recorded on first use is now required: a second
	// connection succeeds against the same target.
	cl, shown, err = dial(login, app.code(t))
	if err != nil {
		t.Fatalf("second connection: %v (%q)", err, shown)
	}
	if out, _, err := run(cl, "echo ok"); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("second connection: %q %v", out, err)
	}
	// A command typed at a terminal (EP-SSH-06).
	typedID := typeAtTerminal(t, cl, "echo typed-"+suffix, func() string {
		var open struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		// The first connection's end is reported by the gateway after the
		// client has gone: wait for it rather than race it.
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			c.call(http.MethodGet, base+"/connections?open=true", nil, http.StatusOK, &open)
			if len(open.Items) == 1 || time.Now().After(deadline) {
				break
			}
		}
		if len(open.Items) != 1 {
			t.Fatalf("open connections: %+v", open.Items)
		}
		return open.Items[0].ID
	})
	_ = cl.Close()
	type commandInfo struct {
		Channel    int    `json:"channel"`
		Source     string `json:"source"`
		Command    string `json:"command"`
		ExitStatus *int   `json:"exit_status"`
	}
	var cmds struct {
		Items []commandInfo `json:"items"`
	}
	c.call(http.MethodGet, base+"/connections/"+typedID+"/commands", nil, http.StatusOK, &cmds)
	var seen []string
	for _, it := range cmds.Items {
		s := fmt.Sprintf("%d:%s:%s", it.Channel, it.Source, it.Command)
		if it.ExitStatus != nil {
			s += fmt.Sprintf(":%d", *it.ExitStatus)
		}
		seen = append(seen, s)
	}
	if want := "1:exec:echo ok:0,2:terminal:echo typed-" + suffix + ",2:terminal:exit"; strings.Join(seen, ",") != want {
		t.Fatalf("commands\n got %s\nwant %s", strings.Join(seen, ","), want)
	}

	// An administrator terminates an open connection (EP-SSH-05): the
	// gateway closes it at its next heartbeat.
	cl, shown, err = dial(login, app.code(t))
	if err != nil {
		t.Fatalf("connection to terminate: %v (%q)", err, shown)
	}
	defer func() { _ = cl.Close() }()
	sess, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	marker := "recorded-" + suffix
	if err := sess.Start("echo " + marker + "; sleep 120"); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = sess.Wait(); close(ended) }()
	type connection struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	var open struct {
		Items []connection `json:"items"`
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		c.call(http.MethodGet, base+"/connections?open=true", nil, http.StatusOK, &open)
		if len(open.Items) == 1 && open.Items[0].Status == "active" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("open connections: %+v", open.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
	id := open.Items[0].ID
	c.call(http.MethodPost, base+"/connections/"+id+"/terminate", map[string]string{"reason": "end-to-end test"},
		http.StatusAccepted, nil)
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the terminated connection stayed open")
	}
	deadline = time.Now().Add(20 * time.Second)
	for {
		var got connection
		c.call(http.MethodGet, base+"/connections/"+id, nil, http.StatusOK, &got)
		if got.Status == "closed" && got.Reason == "terminated" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("terminated connection: %+v", got)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The session was recorded (EP-SSH-04): the gateway uploads the
	// encrypted recording when the channel ends, and the control plane
	// replays it.
	type recordingInfo struct {
		Channel int    `json:"channel"`
		Status  string `json:"status"`
	}
	var recs struct {
		Items []recordingInfo `json:"items"`
	}
	deadline = time.Now().Add(30 * time.Second)
	for {
		c.call(http.MethodGet, base+"/connections/"+id+"/recordings", nil, http.StatusOK, &recs)
		if len(recs.Items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recordings: %+v", recs.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if r := recs.Items[0]; r.Channel != 1 || r.Status != "stored" {
		t.Fatalf("recording: %+v", r)
	}
	cast := c.raw(http.MethodGet, base+"/connections/"+id+"/recordings/1", http.StatusOK)
	header, events, _ := strings.Cut(cast, "\n")
	if !strings.Contains(header, `"version":2`) || !strings.Contains(header, marker) || !strings.Contains(events, `"o", "`+marker) &&
		!strings.Contains(events, `"o","`+marker) {
		t.Fatalf("replay: %q", cast)
	}

	// Its text is searchable (ADR-0122): the control plane indexes the
	// recording once reported, and the hit says where the replay shows it.
	type searchHit struct {
		Kind     string `json:"kind"`
		Channel  int    `json:"channel"`
		OffsetMS *int64 `json:"offset_ms"`
		Text     string `json:"text"`
	}
	var found struct {
		Items []struct {
			ConnectionID string      `json:"connection_id"`
			Items        []searchHit `json:"items"`
		} `json:"items"`
		Pending int `json:"pending"`
	}
	deadline = time.Now().Add(60 * time.Second)
	for {
		c.call(http.MethodGet, base+"/recording-search?q="+marker, nil, http.StatusOK, &found)
		if len(found.Items) == 1 && len(found.Items[0].Items) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording search: %+v", found)
		}
		time.Sleep(time.Second)
	}
	// The command of the channel is a hit too; the line it displayed is
	// the one with the output.
	var hit *searchHit
	for i, h := range found.Items[0].Items {
		if h.Kind == "output" {
			hit = &found.Items[0].Items[i]
		}
	}
	if found.Items[0].ConnectionID != id || hit == nil || hit.Channel != 1 || hit.OffsetMS == nil || hit.Text != marker {
		t.Fatalf("recording search hits: %+v", found.Items[0])
	}

	// SFTP (EP-SSH-03): with download and upload granted, files go both
	// ways and each operation is listed; a deny of uploads then refuses
	// sending a file, and the refusal is listed too.
	// The organization may hold other runs' policies (Community's one,
	// ADR-0113): this run's is changed by its ID.
	c.call(http.MethodPut, base+"/access-policies/"+policy.ID, map[string]any{"name": "e2e " + suffix, "effect": "allow",
		"protocols": []string{"ssh"}, "actions": []string{"connect", "download", "upload"},
		"subjects": map[string]any{"users": []string{verified.User.ID}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusOK, nil)
	file := "bastionos-e2e-" + suffix + ".txt"
	transfer := func(code string) (string, *sftp.Client, *ssh.Client) {
		t.Helper()
		cl, shown, err := dial(login, code)
		if err != nil {
			t.Fatalf("sftp sign-in: %v (%q)", err, shown)
		}
		sc, err := sftp.NewClient(cl)
		if err != nil {
			t.Fatalf("sftp through the gateway: %v", err)
		}
		// The newest open connection is this one.
		c.call(http.MethodGet, base+"/connections?open=true", nil, http.StatusOK, &open)
		if len(open.Items) == 0 {
			t.Fatal("no open connection")
		}
		return open.Items[0].ID, sc, cl
	}
	sftpID, sc, cl := transfer(app.code(t))
	f, err := sc.Create(file)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if _, err := f.Write([]byte("hello " + suffix)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = sc.Open(file)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "hello "+suffix {
		t.Fatalf("download: %q %v", got, err)
	}
	_ = sc.Close()
	_ = cl.Close()
	type transferInfo struct {
		Operation string `json:"operation"`
		Path      string `json:"path"`
		Bytes     int64  `json:"bytes"`
		Outcome   string `json:"outcome"`
	}
	var transfers struct {
		Items []transferInfo `json:"items"`
	}
	c.call(http.MethodGet, base+"/connections/"+sftpID+"/transfers", nil, http.StatusOK, &transfers)
	size := int64(len("hello " + suffix))
	if len(transfers.Items) != 2 || transfers.Items[0] != (transferInfo{"upload", file, size, "ok"}) ||
		transfers.Items[1] != (transferInfo{"download", file, size, "ok"}) {
		t.Fatalf("transfers: %+v", transfers.Items)
	}

	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e no uploads " + suffix, "effect": "deny",
		"actions": []string{"upload"}, "subjects": map[string]any{"users": []string{verified.User.ID}},
		"targets": map[string]any{"assets": []string{a.ID}}}, http.StatusCreated, nil)
	sftpID, sc, cl = transfer(app.code(t))
	if _, err := sc.Create(file + ".2"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("upload with uploads denied: %v", err)
	}
	if err := sc.Remove(file); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("remove with uploads denied: %v", err)
	}
	_ = sc.Close()
	_ = cl.Close()
	c.call(http.MethodGet, base+"/connections/"+sftpID+"/transfers", nil, http.StatusOK, &transfers)
	if len(transfers.Items) < 2 || transfers.Items[0] != (transferInfo{"upload", file + ".2", 0, "denied"}) ||
		transfers.Items[1] != (transferInfo{"remove", file, 0, "denied"}) {
		t.Fatalf("refused transfers: %+v", transfers.Items)
	}

	// The web terminal (EP-SSH-02): a ticket from the console, a WebSocket
	// through the console's own origin, a shell recorded and its command
	// line reported like an SSH terminal's.
	webTerminal(t, c, e.web, base, e.targetUser, asset, "echo web-"+suffix)

	// Ad hoc commands (ADR-0035): a run decided by the control plane, its
	// command (never the browser's) run by the gateway, output and exit
	// status streamed, then recorded on the run.
	adhocRun(t, c, e.web, base, acct.ID, "echo adhoc-"+suffix+"; exit 3", "adhoc-"+suffix, 3)

	// Password rotation (ADR-0070): on a target of its own, since the
	// others keep the run's password for the next tests.
	if rt := os.Getenv("BASTION_E2E_ROTATION_TARGET"); rt != "" {
		rotatePassword(t, e, c, base, rt, verified.User.ID, suffix)
	}
	// SSH key rotation (ADR-0085): on a target that signs in by key only.
	if kt := os.Getenv("BASTION_E2E_KEY_TARGET"); kt != "" {
		rotateKey(t, e, c, base, kt, os.Getenv("BASTION_E2E_KEY_TARGET_KEY"), verified.User.ID, suffix)
	}

	// Live monitoring (ADR-0036): an administrator, with a reason, watches
	// a web terminal through the gateway that holds it, read-only.
	liveView(t, c, e.web, base, e.targetUser, asset, suffix)

	// Session sharing (ADR-0037): the user invites another member, who
	// observes, then types once their own access allows it.
	shareSession(t, e, c, base, orgSlug, a.ID, e.targetUser, asset, suffix)

	// Two replicas (ADR-0038, compose.ha.yaml): a native connection held
	// by the second one, watched through the console, which reaches the
	// first one.
	if g2 := os.Getenv("BASTION_E2E_SSH2"); g2 != "" {
		relayedView(t, c, e.web, base, g2, login, password, app, suffix)
	}

	// Zones (ADR-0040): a target the gateway cannot reach, reached through
	// the zone's jump host; the same target without its zone fails.
	if jump, inner := os.Getenv("BASTION_E2E_JUMP"), os.Getenv("BASTION_E2E_ZONE_TARGET"); jump != "" && inner != "" {
		zoneJump(t, e, c, base, verified.User.ID, admin, suffix, jump, inner, func(login string) (*ssh.Client, string, error) {
			return dial(login, app.code(t))
		}, run)
	}
	// Site connectors and access relays are the Enterprise build's
	// (ADR-0111): the Community build declares none, whatever the license
	// opens.
	if !enterpriseBuild {
		c.call(http.MethodPost, base+"/connectors", map[string]string{"name": "site-" + suffix}, http.StatusForbidden, nil)
	}
	if cmd, site := os.Getenv("BASTION_E2E_CONNECTOR_CMD"), os.Getenv("BASTION_E2E_SITE_TARGET"); enterpriseBuild && cmd != "" && site != "" {
		siteConnector(t, e, c, base, verified.User.ID, admin, suffix, cmd, site, func(login string) (*ssh.Client, string, error) {
			return dial(login, app.code(t))
		}, run)
	}

	// An access relay (ADR-0043): the central BastionOS dials out to it;
	// only external members sign in through it, over SSH for now.
	if cmd := os.Getenv("BASTION_E2E_RELAY_CMD"); enterpriseBuild && cmd != "" {
		accessRelay(t, e, c, base, orgSlug, a.ID, asset, suffix, cmd, os.Getenv("BASTION_E2E_RELAY_LINK"), os.Getenv("BASTION_E2E_RELAY_SSH"),
			os.Getenv("BASTION_E2E_RELAY_WEB"), login, func(addr string) (*ssh.Client, string, error) { return dialAt(addr, login, app.code(t)) }, run)
	}

	// Command policies (EP-CMD-01): a refused line never runs on the real
	// shell, typed key by key or typed ahead in one write, and a refused
	// command is never sent.
	forbidden := "/tmp/bastionos-denied-" + suffix
	c.call(http.MethodPost, base+"/command-policies", map[string]any{"name": "e2e no touch " + suffix, "priority": 10, "action": "deny",
		"match": "regex", "patterns": []string{`^touch\s+/tmp/bastionos-denied`}}, http.StatusCreated, nil)
	cl, shown, err = dial(login, app.code(t))
	if err != nil {
		t.Fatalf("dial: %v %q", err, shown)
	}
	if out, errOut, err := run(cl, "touch "+forbidden); err == nil || !strings.Contains(errOut, `policy "e2e no touch `+suffix+`"`) {
		t.Fatalf("refused command: %v %q %q", err, out, errOut)
	}
	policyShell(t, cl, "touch "+forbidden, "echo before; touch "+forbidden)
	if out, _, err := run(cl, "ls "+forbidden+" 2>&1; true"); err != nil || !strings.Contains(out, "No such file") {
		t.Fatalf("a refused command ran: %v %q", err, out)
	}
	_ = cl.Close()

	// A wrong code and an unknown account are refused.
	if _, _, err := dial(login, "000000"); err == nil {
		t.Fatal("wrong code accepted")
	}
	if _, shown, err := dial(admin+"#nobody@"+asset, app.code(t)); err == nil || !strings.Contains(shown, "No such account") {
		t.Fatalf("unknown account: %v %q", err, shown)
	}
}

// typeAtTerminal opens a shell with a terminal, types line and waits for
// its output, calls during while the shell is open, then types exit.
func typeAtTerminal(t *testing.T, cl *ssh.Client, line string, during func() string) string {
	t.Helper()
	sh, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sh.Close() }()
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sh.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var shown strings.Builder
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := out.Read(b)
			mu.Lock()
			shown.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	wait := func(what string, times int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			mu.Lock()
			s := shown.String()
			mu.Unlock()
			if strings.Count(s, what) >= times {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("terminal: waiting for %q in %q", what, s)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	wait("$ ", 1) // the prompt
	// Typed key by key, as a person does.
	result := strings.TrimPrefix(line, "echo ")
	for _, k := range line + "\r" {
		if _, err := in.Write([]byte(string(k))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	wait(result, 2) // echoed, then printed
	wait("$ ", 2)
	id := during()
	if _, err := in.Write([]byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	_ = sh.Wait()
	return id
}

// policyShell types refused at a real shell key by key, then ahead in one
// write, and checks that each was refused before it ran.
func policyShell(t *testing.T, cl *ssh.Client, refused, ahead string) {
	t.Helper()
	sh, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sh.Close() }()
	if err := sh.RequestPty("xterm", 24, 120, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sh.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var shown strings.Builder
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := out.Read(b)
			mu.Lock()
			shown.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	wait := func(what string, times int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			mu.Lock()
			s := shown.String()
			mu.Unlock()
			if strings.Count(s, what) >= times {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("terminal: waiting for %q in %q", what, s)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	const notice = "refused by the BastionOS policy"
	wait("$ ", 1)
	for _, k := range refused + "\r" {
		if _, err := in.Write([]byte(string(k))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	wait(notice, 1)
	wait("$ ", 2)
	if _, err := in.Write([]byte(ahead + "\r")); err != nil {
		t.Fatal(err)
	}
	wait(notice, 2)
	wait("$ ", 3)
	mu.Lock()
	s := shown.String()
	mu.Unlock()
	if strings.Contains(s, "before\r\n") {
		t.Fatalf("a refused line ran in part: %q", s)
	}
	if _, err := in.Write([]byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	_ = sh.Wait()
}

// rotatePassword rotates the password of an account on target (host:port)
// through the console and the gateway, then checks that the target took
// it: a terminal opened with the account's secret, now the new password,
// signs in (the target was given no other).
func rotatePassword(t *testing.T, e env, c *console, base, target, user, suffix string) {
	t.Helper()
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("BASTION_E2E_ROTATION_TARGET: %v", err)
	}
	portN, _ := strconv.Atoi(port)
	asset := "rotate-" + suffix
	var a, acct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": asset, "address": host, "platform": "linux",
		"protocols": []map[string]any{{"name": "ssh", "port": portN}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
	// Without access to the account, no rotation.
	c.call(http.MethodPost, base+"/accounts/"+acct.ID+"/rotations", map[string]any{}, http.StatusForbidden, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e rotation " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{user}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, nil)
	var start struct {
		Rotation struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"rotation"`
		Ticket string `json:"ticket"`
	}
	c.call(http.MethodPost, base+"/accounts/"+acct.ID+"/rotations", map[string]any{}, http.StatusCreated, &start)
	if start.Rotation.Status != "pending" || start.Ticket == "" {
		t.Fatalf("rotation: %+v", start)
	}
	// One at a time; the secret is not replaced meanwhile.
	c.call(http.MethodPost, base+"/accounts/"+acct.ID+"/rotations", map[string]any{}, http.StatusConflict, nil)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": "x"}, http.StatusConflict, nil)

	runRotation(t, e, start.Ticket)
	var list struct {
		Items []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/accounts/"+acct.ID+"/rotations", nil, http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].ID != start.Rotation.ID || list.Items[0].Status != "succeeded" {
		t.Fatalf("rotations: %+v", list.Items)
	}
	// The account's secret, now the new password, does.
	webTerminal(t, c, e.web, base, e.targetUser, asset, "echo rotated-"+suffix)
}

// runRotation presents a rotation's ticket on the gateway's WebSocket as
// the console does, and checks that it succeeded without the browser
// being sent anything of the target.
func runRotation(t *testing.T, e env, ticket string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.web, "http")+"/terminal/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {e.web}}})
	if err != nil {
		t.Fatalf("rotation: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	msg, _ := json.Marshal(map[string]any{"type": "start", "ticket": ticket})
	if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageBinary {
			t.Fatalf("rotation: the browser was sent terminal output %q", data)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
		if m["type"] == "exit" || m["type"] == "error" {
			break
		}
	}
	if len(got) != 3 || got[0]["type"] != "ready" || got[0]["mode"] != "rotate" || got[1]["type"] != "rotation" ||
		got[1]["outcome"] != "succeeded" || got[2]["type"] != "exit" {
		t.Fatalf("rotation messages: %v", got)
	}
}

// rotateKey rotates the SSH key of an account on target (host:port),
// which signs in with privateKey only, then checks that the target took
// the new key: a terminal opened with the account's secret signs in.
func rotateKey(t *testing.T, e env, c *console, base, target, privateKey, user, suffix string) {
	t.Helper()
	host, port, err := net.SplitHostPort(target)
	if err != nil || privateKey == "" {
		t.Fatalf("BASTION_E2E_KEY_TARGET and BASTION_E2E_KEY_TARGET_KEY: %v", err)
	}
	portN, _ := strconv.Atoi(port)
	asset := "rotate-key-" + suffix
	var a, acct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": asset, "address": host, "platform": "linux",
		"protocols": []map[string]any{{"name": "ssh", "port": portN}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "ssh_key"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"private_key": privateKey}, http.StatusNoContent, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e key rotation " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{user}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, nil)
	// The key the target started with signs in.
	webTerminal(t, c, e.web, base, e.targetUser, asset, "echo key-"+suffix)
	var start struct {
		Ticket string `json:"ticket"`
	}
	c.call(http.MethodPost, base+"/accounts/"+acct.ID+"/rotations", map[string]any{}, http.StatusCreated, &start)
	runRotation(t, e, start.Ticket)
	var list struct {
		Items []struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/accounts/"+acct.ID+"/rotations", nil, http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].Status != "succeeded" || list.Items[0].Reason != "" {
		t.Fatalf("key rotations: %+v", list.Items)
	}
	// The account's secret, now the new key, signs in (that the old one
	// no longer does: TestKeyCommandsLive and TestRotateKey).
	webTerminal(t, c, e.web, base, e.targetUser, asset, "echo key-rotated-"+suffix)
}

// webTerminal opens a web terminal on account@asset as the console's
// browser would, types line and exit, and checks what was recorded.
func webTerminal(t *testing.T, c *console, web, base, account, asset, line string) {
	t.Helper()
	if web == "" {
		t.Fatal("BASTION_E2E_WEB: the console's address is needed for the web terminal")
	}
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	c.call(http.MethodPost, base+"/terminal-tickets", map[string]string{"account": account, "asset": asset}, http.StatusCreated, &ticket)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(web, "http") + "/terminal/ws"
	// A page of another site is refused.
	if ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://elsewhere.example"}}}); err == nil {
		_ = ws.CloseNow()
		t.Fatal("web terminal opened from another origin")
	}
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
	if err != nil {
		t.Fatalf("web terminal: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	start, _ := json.Marshal(map[string]any{"type": "start", "ticket": ticket.Ticket, "cols": 100, "rows": 30})
	if err := ws.Write(ctx, websocket.MessageText, start); err != nil {
		t.Fatal(err)
	}
	var shown strings.Builder
	next := func() map[string]any {
		t.Helper()
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("web terminal: %v (shown %q)", err, shown.String())
			}
			if typ == websocket.MessageBinary {
				shown.Write(data)
				if strings.Count(shown.String(), "$ ") > 0 || strings.Contains(shown.String(), "# ") {
					return nil
				}
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	if m := next(); m["type"] != "ready" {
		t.Fatalf("web terminal: %v", m)
	}
	for next() != nil { // the prompt
	}
	for _, k := range line + "\r" {
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(string(k))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	result := strings.TrimPrefix(line, "echo ")
	for strings.Count(shown.String(), result) < 2 {
		if m := next(); m != nil {
			t.Fatalf("web terminal: %v (shown %q)", m, shown.String())
		}
	}
	for _, k := range "exit\r" {
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(string(k))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	var exit map[string]any
	for exit == nil {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("web terminal: no exit message: %v (shown %q)", err, shown.String())
		}
		if typ == websocket.MessageText {
			if err := json.Unmarshal(data, &exit); err != nil {
				t.Fatal(err)
			}
		}
	}
	if exit["type"] != "exit" || exit["status"] != float64(0) {
		t.Fatalf("web terminal exit: %v", exit)
	}

	// The connection, newest first, with its command lines and recording.
	var conns struct {
		Items []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/connections?limit=1", nil, http.StatusOK, &conns)
	if len(conns.Items) != 1 {
		t.Fatal("no connection")
	}
	id := conns.Items[0].ID
	var cmds struct {
		Items []struct {
			Source  string `json:"source"`
			Command string `json:"command"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/connections/"+id+"/commands", nil, http.StatusOK, &cmds)
	var got []string
	for _, it := range cmds.Items {
		got = append(got, it.Source+":"+it.Command)
	}
	if strings.Join(got, ",") != "terminal:"+line+",terminal:exit" {
		t.Fatalf("web terminal commands: %q", got)
	}
	var recs struct {
		Items []struct {
			Status string `json:"status"`
		} `json:"items"`
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		c.call(http.MethodGet, base+"/connections/"+id+"/recordings", nil, http.StatusOK, &recs)
		if len(recs.Items) == 1 && recs.Items[0].Status == "stored" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("web terminal recording: %+v", recs.Items)
		}
		time.Sleep(200 * time.Millisecond)
	}
	cast := c.raw(http.MethodGet, base+"/connections/"+id+"/recordings/1", http.StatusOK)
	if header, _, _ := strings.Cut(cast, "\n"); !strings.Contains(header, `"width":100`) || !strings.Contains(cast, result) {
		t.Fatalf("web terminal replay: %q", cast)
	}

	// A ticket opens one terminal only.
	ws2, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws2.CloseNow() }()
	if err := ws2.Write(ctx, websocket.MessageText, start); err != nil {
		t.Fatal(err)
	}
	_, data, err := ws2.Read(ctx)
	if err != nil || !strings.Contains(string(data), "UNAUTHENTICATED") {
		t.Fatalf("ticket used twice: %s %v", data, err)
	}
}

// adhocRun runs command on account through an ad hoc run, as the console
// would, and checks its output, its exit status and the run's record.
func adhocRun(t *testing.T, c *console, web, base, account, command, want string, status int) {
	t.Helper()
	var run struct {
		ID      string `json:"id"`
		Total   int    `json:"targets_total"`
		Refused int    `json:"targets_refused"`
	}
	c.call(http.MethodPost, base+"/adhoc-runs", map[string]any{"command": command, "account_ids": []string{account}}, http.StatusCreated, &run)
	if run.Total != 1 || run.Refused != 0 {
		t.Fatalf("ad hoc run: %+v", run)
	}
	var tickets struct {
		Items []struct {
			Ticket string `json:"ticket"`
		} `json:"items"`
	}
	c.call(http.MethodPost, base+"/adhoc-runs/"+run.ID+"/tickets", map[string]any{"account_ids": []string{account}}, http.StatusCreated, &tickets)
	if len(tickets.Items) != 1 {
		t.Fatalf("ad hoc tickets: %+v", tickets)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(web, "http")+"/terminal/ws", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
	if err != nil {
		t.Fatalf("ad hoc: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	start, _ := json.Marshal(map[string]any{"type": "start", "ticket": tickets.Items[0].Ticket})
	if err := ws.Write(ctx, websocket.MessageText, start); err != nil {
		t.Fatal(err)
	}
	var shown strings.Builder
	var exit map[string]any
	for exit == nil || exit["type"] == "ready" {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("ad hoc: %v (shown %q)", err, shown.String())
		}
		if typ == websocket.MessageBinary {
			shown.Write(data)
			continue
		}
		exit = nil
		if err := json.Unmarshal(data, &exit); err != nil {
			t.Fatal(err)
		}
	}
	if exit["type"] != "exit" || exit["status"] != float64(status) || !strings.Contains(shown.String(), want) {
		t.Fatalf("ad hoc exit: %v (shown %q)", exit, shown.String())
	}
	var got struct {
		Opened  int `json:"targets_opened"`
		Targets []struct {
			ConnectionID string `json:"connection_id"`
			ExitStatus   *int   `json:"exit_status"`
		} `json:"targets"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.call(http.MethodGet, base+"/adhoc-runs/"+run.ID, nil, http.StatusOK, &got)
		if len(got.Targets) == 1 && got.Targets[0].ExitStatus != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ad hoc run record: %+v", got)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if got.Opened != 1 || got.Targets[0].ConnectionID == "" || *got.Targets[0].ExitStatus != status {
		t.Fatalf("ad hoc run record: %+v", got)
	}
}

// liveView opens a web terminal on account@asset, then watches it live:
// the backlog, what follows, and the end of the view with the connection.
func liveView(t *testing.T, c *console, web, base, account, asset, suffix string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(web, "http") + "/terminal/ws"
	dialWS := func(first map[string]any) *websocket.Conn {
		t.Helper()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
		if err != nil {
			t.Fatalf("live view: %v", err)
		}
		msg, _ := json.Marshal(first)
		if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		return ws
	}
	// read reads until want is shown (any output when want is empty), or
	// returns the next control message.
	read := func(ws *websocket.Conn, shown *strings.Builder, want string) map[string]any {
		t.Helper()
		for want == "" || !strings.Contains(shown.String(), want) {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("live view: %v (shown %q, want %q)", err, shown.String(), want)
			}
			if typ == websocket.MessageBinary {
				shown.Write(data)
				if want == "" {
					return nil
				}
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
		return nil
	}
	typeLine := func(ws *websocket.Conn, line string) {
		t.Helper()
		for _, k := range line + "\r" {
			if err := ws.Write(ctx, websocket.MessageBinary, []byte(string(k))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	var ticket struct {
		Ticket string `json:"ticket"`
	}
	c.call(http.MethodPost, base+"/terminal-tickets", map[string]string{"account": account, "asset": asset}, http.StatusCreated, &ticket)
	user := dialWS(map[string]any{"type": "start", "ticket": ticket.Ticket, "cols": 90, "rows": 25})
	defer func() { _ = user.CloseNow() }()
	var shown strings.Builder
	ready := read(user, &shown, "")
	id, _ := ready["connection"].(string)
	if ready["type"] != "ready" || id == "" {
		t.Fatalf("live view, user: %v", ready)
	}
	before, after := "live-before-"+suffix, "live-after-"+suffix
	typeLine(user, "echo "+before)
	for strings.Count(shown.String(), before) < 2 {
		if m := read(user, &shown, ""); m != nil {
			t.Fatalf("live view, user: %v", m)
		}
	}

	var mt struct {
		Ticket string `json:"ticket"`
	}
	if !enterpriseBuild {
		// Live monitoring is the Enterprise build's (ADR-0098): the
		// Community build refuses it, whatever the license opens.
		c.call(http.MethodPost, base+"/connections/"+id+"/monitor-tickets", map[string]string{"reason": "e2e " + suffix}, http.StatusForbidden, nil)
		typeLine(user, "exit")
		for m := read(user, &shown, ""); m == nil || m["type"] != "exit"; m = read(user, &shown, "") {
		}
		return
	}
	c.call(http.MethodPost, base+"/connections/"+id+"/monitor-tickets", map[string]string{"reason": "e2e " + suffix}, http.StatusCreated, &mt)
	watcher := dialWS(map[string]any{"type": "watch", "ticket": mt.Ticket})
	defer func() { _ = watcher.CloseNow() }()
	var seen strings.Builder
	if m := read(watcher, &seen, ""); m["type"] != "ready" || m["mode"] != "watch" || m["cols"] != float64(90) || m["rows"] != float64(25) {
		t.Fatalf("live view ready: %v", m)
	}
	if m := read(watcher, &seen, before); m != nil {
		t.Fatalf("live view backlog: %v", m)
	}
	// What the watcher types goes nowhere.
	if err := watcher.Write(ctx, websocket.MessageBinary, []byte("touch /tmp/watcher\r")); err != nil {
		t.Fatal(err)
	}
	typeLine(user, "echo "+after)
	if m := read(watcher, &seen, after); m != nil {
		t.Fatalf("live view output: %v", m)
	}
	typeLine(user, "exit")
	m := read(watcher, &seen, "")
	for m == nil || m["type"] != "exit" {
		m = read(watcher, &seen, "")
	}
	if m == nil || m["reason"] != "connection_ended" {
		t.Fatalf("live view end: %v", m)
	}
	if strings.Contains(shown.String(), "watcher") {
		t.Fatalf("the watcher's keys reached the terminal: %q", shown.String())
	}
	// The ticket was used.
	again := dialWS(map[string]any{"type": "watch", "ticket": mt.Ticket})
	defer func() { _ = again.CloseNow() }()
	if m := read(again, &seen, ""); m["type"] != "error" {
		t.Fatalf("live view ticket used twice: %v", m)
	}
}

// shareSession opens a web terminal on account@asset, invites a second
// member of the organization with control, and checks that the invitee
// sees it, gets control only once their own access allows it, types a
// line attributed to them, and is cut off when the invitation is revoked;
// then does the same with a guest link (ADR-0123).
func shareSession(t *testing.T, e env, c *console, base, orgSlug, assetID, account, asset, suffix string) {
	t.Helper()
	web := e.web
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(web, "http") + "/terminal/ws"
	dialWS := func(first map[string]any) *websocket.Conn {
		t.Helper()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
		if err != nil {
			t.Fatalf("sharing: %v", err)
		}
		msg, _ := json.Marshal(first)
		if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		return ws
	}
	read := func(ws *websocket.Conn, shown *strings.Builder, want string) map[string]any {
		t.Helper()
		for want == "" || !strings.Contains(shown.String(), want) {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("sharing: %v (shown %q, want %q)", err, shown.String(), want)
			}
			if typ == websocket.MessageBinary {
				shown.Write(data)
				if want == "" {
					return nil
				}
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
		return nil
	}
	typeLine := func(ws *websocket.Conn, line string) {
		t.Helper()
		for _, k := range line + "\r" {
			if err := ws.Write(ctx, websocket.MessageBinary, []byte(string(k))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// The invitee: another member, with their own authenticator app.
	guest, guestPassword := "e2e-guest-"+suffix, "E2e-"+random(t, 16)
	e.setPassword(t, guest, orgSlug, guestPassword)
	g := &console{t: t, base: e.api}
	gs := g.login(guest, guestPassword)
	if gs.MFAState == "enroll" {
		var enrol struct {
			Secret string `json:"secret"`
		}
		g.call(http.MethodPost, "/me/mfa/totp", nil, http.StatusCreated, &enrol)
		app := &authenticator{secret: enrol.Secret}
		var confirmed struct {
			Session sessionInfo `json:"session"`
		}
		g.call(http.MethodPost, "/me/mfa/totp/confirm", map[string]string{"code": app.code(t)}, http.StatusOK, &confirmed)
		g.csrf = confirmed.Session.CSRF
	} else if gs.MFAState != "complete" {
		t.Fatalf("invitee: state %q", gs.MFAState)
	}

	// The user's terminal.
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	c.call(http.MethodPost, base+"/terminal-tickets", map[string]string{"account": account, "asset": asset}, http.StatusCreated, &ticket)
	user := dialWS(map[string]any{"type": "start", "ticket": ticket.Ticket, "cols": 90, "rows": 25})
	defer func() { _ = user.CloseNow() }()
	var shown strings.Builder
	ready := read(user, &shown, "")
	id, _ := ready["connection"].(string)
	if ready["type"] != "ready" || id == "" {
		t.Fatalf("sharing, user: %v", ready)
	}
	// Typing waits for the prompt, as a person does.
	for !strings.Contains(shown.String(), "$ ") && !strings.Contains(shown.String(), "# ") {
		if m := read(user, &shown, ""); m != nil {
			t.Fatalf("sharing, user: %v", m)
		}
	}
	before := "share-before-" + suffix
	typeLine(user, "echo "+before)
	for strings.Count(shown.String(), before) < 2 {
		if m := read(user, &shown, ""); m != nil {
			t.Fatalf("sharing, user: %v", m)
		}
	}

	// The invitation, with control; the invitee lists it and joins.
	var sh struct {
		ID      string `json:"id"`
		Mode    string `json:"mode"`
		InForce bool   `json:"in_force"`
	}
	c.call(http.MethodPost, base+"/connections/"+id+"/shares", map[string]any{"username": guest, "mode": "control"}, http.StatusCreated, &sh)
	if sh.Mode != "control" || !sh.InForce {
		t.Fatalf("share: %+v", sh)
	}
	c.call(http.MethodPost, base+"/connections/"+id+"/shares", map[string]any{"username": guest}, http.StatusConflict, nil)
	var mine struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	g.call(http.MethodGet, base+"/my-shares", nil, http.StatusOK, &mine)
	if len(mine.Items) != 1 || mine.Items[0].ID != sh.ID {
		t.Fatalf("my shares: %+v", mine.Items)
	}
	var st struct {
		Ticket string `json:"ticket"`
	}
	g.call(http.MethodPost, base+"/shares/"+sh.ID+"/tickets", nil, http.StatusCreated, &st)
	joined := dialWS(map[string]any{"type": "join", "ticket": st.Ticket})
	defer func() { _ = joined.CloseNow() }()
	var seen strings.Builder
	// Control is refused while the invitee's own access does not allow
	// connecting to the account.
	if m := read(joined, &seen, ""); m["type"] != "ready" || m["mode"] != "join" || m["access"] != "observe" || m["control_refused"] != true {
		t.Fatalf("join ready: %v", m)
	}
	if m := read(joined, &seen, before); m != nil {
		t.Fatalf("join backlog: %v", m)
	}
	if err := joined.Write(ctx, websocket.MessageBinary, []byte("touch /tmp/observer\r")); err != nil {
		t.Fatal(err)
	}

	// An access policy for the invitee: control at the next heartbeat.
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e guest " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{gs.User.ID}}, "targets": map[string]any{"assets": []string{assetID}}},
		http.StatusCreated, nil)
	m := read(joined, &seen, "")
	for m == nil {
		m = read(joined, &seen, "")
	}
	if m["type"] != "access" || m["access"] != "control" || m["control_refused"] == true {
		t.Fatalf("join access: %v", m)
	}
	guestLine := "guest-" + suffix
	typeLine(joined, "echo "+guestLine)
	for strings.Count(shown.String(), guestLine) < 2 {
		if m := read(user, &shown, ""); m != nil {
			t.Fatalf("sharing, user: %v", m)
		}
	}
	if m := read(joined, &seen, guestLine); m != nil {
		t.Fatalf("join output: %v", m)
	}

	// The user revokes: the invitee's view ends.
	c.call(http.MethodPost, base+"/shares/"+sh.ID+"/revoke", nil, http.StatusOK, nil)
	m = read(joined, &seen, "")
	for m == nil || m["type"] != "exit" {
		m = read(joined, &seen, "")
	}
	if m["reason"] != "share_revoked" {
		t.Fatalf("join end: %v", m)
	}
	g.call(http.MethodPost, base+"/shares/"+sh.ID+"/tickets", nil, http.StatusConflict, nil)

	// A guest link (ADR-0123): someone without an account opens it, waits
	// until the user lets them in, joins, types with control, and is cut
	// off when the user revokes.
	var gl struct {
		Share struct {
			ID string `json:"id"`
		} `json:"share"`
		Token string `json:"token"`
	}
	c.call(http.MethodPost, base+"/connections/"+id+"/guest-shares", map[string]any{"name": "e2e guest " + suffix, "mode": "control"},
		http.StatusCreated, &gl)
	anon := &console{t: t, base: c.base, client: c.client}
	var claimed struct {
		Claim string `json:"claim"`
		State struct {
			Status string `json:"status"`
		} `json:"state"`
	}
	anon.call(http.MethodPost, "/guest/claim", map[string]string{"token": gl.Token}, http.StatusOK, &claimed)
	if claimed.Claim == "" || claimed.State.Status != "waiting" {
		t.Fatalf("guest claim: %+v", claimed)
	}
	anon.call(http.MethodPost, "/guest/claim", map[string]string{"token": gl.Token}, http.StatusConflict, nil)
	link := map[string]string{"token": gl.Token, "claim": claimed.Claim}
	anon.call(http.MethodPost, "/guest/tickets", link, http.StatusConflict, nil)
	c.call(http.MethodPost, base+"/shares/"+gl.Share.ID+"/admit", nil, http.StatusOK, nil)
	var gt struct {
		Ticket string `json:"ticket"`
	}
	anon.call(http.MethodPost, "/guest/tickets", link, http.StatusCreated, &gt)
	visitor := dialWS(map[string]any{"type": "join", "ticket": gt.Ticket})
	defer func() { _ = visitor.CloseNow() }()
	var vseen strings.Builder
	if m := read(visitor, &vseen, ""); m["type"] != "ready" || m["mode"] != "join" || m["access"] != "control" {
		t.Fatalf("guest ready: %v", m)
	}
	visitorLine := "visitor-" + suffix
	typeLine(visitor, "echo "+visitorLine)
	for strings.Count(shown.String(), visitorLine) < 2 {
		if m := read(user, &shown, ""); m != nil {
			t.Fatalf("sharing, user: %v", m)
		}
	}
	c.call(http.MethodPost, base+"/shares/"+gl.Share.ID+"/revoke", nil, http.StatusOK, nil)
	m = read(visitor, &vseen, "")
	for m == nil || m["type"] != "exit" {
		m = read(visitor, &vseen, "")
	}
	if m["reason"] != "share_revoked" {
		t.Fatalf("guest end: %v", m)
	}
	anon.call(http.MethodPost, "/guest/tickets", link, http.StatusConflict, nil)
	typeLine(user, "exit")
	for m := read(user, &shown, ""); m == nil || m["type"] != "exit"; m = read(user, &shown, "") {
	}
	if strings.Contains(shown.String(), "observer") {
		t.Fatalf("an observer's keys reached the terminal: %q", shown.String())
	}

	// The line typed by the invitee is attributed to them.
	var cmds struct {
		Items []struct {
			Command string   `json:"command"`
			TypedBy []string `json:"typed_by"`
		} `json:"items"`
	}
	var got []string
	deadline := time.Now().Add(20 * time.Second)
	for {
		c.call(http.MethodGet, base+"/connections/"+id+"/commands", nil, http.StatusOK, &cmds)
		got = got[:0]
		for _, it := range cmds.Items {
			got = append(got, it.Command+":"+strings.Join(it.TypedBy, "+"))
		}
		if len(got) >= 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if want := "echo " + before + ":,echo " + guestLine + ":" + gs.User.ID + ",echo " + visitorLine + ":" + gl.Share.ID + ",exit:"; strings.Join(got, ",") != want {
		t.Fatalf("shared commands\n got %s\nwant %s", strings.Join(got, ","), want)
	}
}

// relayedView opens a shell through the second replica at gw2, watches it
// through the console's replica, and checks that the view is relayed: the
// backlog, what follows, and the end with the connection.
func relayedView(t *testing.T, c *console, web, base, gw2, login, password string, app *authenticator, suffix string) {
	t.Helper()
	code := app.code(t)
	cl, err := ssh.Dial("tcp", gw2, &ssh.ClientConfig{
		User: login,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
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
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
		Timeout:         20 * time.Second,
	})
	if err != nil {
		t.Fatalf("second replica: %v", err)
	}
	defer func() { _ = cl.Close() }()
	sess, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.RequestPty("xterm", 25, 90, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuilder
	sess.Stdout = &out
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	waitOut := func(want string, n int) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); strings.Count(out.String(), want) < n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("second replica: %q not shown (%q)", want, out.String())
			}
		}
	}
	waitOut("$ ", 1)
	before, after := "relay-before-"+suffix, "relay-after-"+suffix
	_, _ = in.Write([]byte("echo " + before + "\r"))
	waitOut(before, 2)

	var open struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/connections?open=true", nil, http.StatusOK, &open)
	if len(open.Items) == 0 {
		t.Fatal("no open connection")
	}
	id := open.Items[0].ID
	var mt struct {
		Ticket string `json:"ticket"`
	}
	if !enterpriseBuild {
		c.call(http.MethodPost, base+"/connections/"+id+"/monitor-tickets", map[string]string{"reason": "e2e relay " + suffix}, http.StatusForbidden, nil)
		_, _ = in.Write([]byte("exit\r"))
		_ = sess.Wait()
		return
	}
	c.call(http.MethodPost, base+"/connections/"+id+"/monitor-tickets", map[string]string{"reason": "e2e relay " + suffix}, http.StatusCreated, &mt)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(web, "http")+"/terminal/ws", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web}}})
	if err != nil {
		t.Fatalf("relayed view: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	msg, _ := json.Marshal(map[string]any{"type": "watch", "ticket": mt.Ticket})
	if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatal(err)
	}
	var seen strings.Builder
	read := func(want string) map[string]any {
		t.Helper()
		for want == "" || !strings.Contains(seen.String(), want) {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("relayed view: %v (seen %q, want %q)", err, seen.String(), want)
			}
			if typ == websocket.MessageBinary {
				seen.Write(data)
				if want == "" {
					return nil
				}
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
		return nil
	}
	if m := read(""); m["type"] != "ready" || m["mode"] != "watch" || m["cols"] != float64(90) {
		t.Fatalf("relayed view ready: %v", m)
	}
	if m := read(before); m != nil {
		t.Fatalf("relayed backlog: %v", m)
	}
	_, _ = in.Write([]byte("echo " + after + "\r"))
	if m := read(after); m != nil {
		t.Fatalf("relayed output: %v", m)
	}
	_, _ = in.Write([]byte("exit\r"))
	m := read("")
	for m == nil || m["type"] != "exit" {
		m = read("")
	}
	if m["reason"] != "connection_ended" {
		t.Fatalf("relayed view end: %v", m)
	}
}

// syncBuilder is a strings.Builder written by one goroutine and read by
// another.
type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// zoneJump puts a target that only the jump host reaches in a zone whose
// jump account is on that jump host, and connects to it through the
// gateway (ADR-0040). The same address as an asset of no zone fails.
func zoneJump(t *testing.T, e env, c *console, base, user, admin, suffix, jump, inner string,
	dial func(login string) (*ssh.Client, string, error), run func(*ssh.Client, string) (string, string, error)) {
	t.Helper()
	hostPort := func(s string) (string, int) {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		return h, n
	}
	// asset creates an asset with an account of the target's user and
	// password, and returns both.
	asset := func(name, addr, zone string) (string, string) {
		t.Helper()
		h, p := hostPort(addr)
		body := map[string]any{"name": name, "address": h, "platform": "linux", "protocols": []map[string]any{{"name": "ssh", "port": p}}}
		if zone != "" {
			body["zone_id"] = zone
		}
		var a, acct created
		c.call(http.MethodPost, base+"/assets", body, http.StatusCreated, &a)
		c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
			http.StatusCreated, &acct)
		c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
		return a.ID, acct.ID
	}
	_, jumpAccount := asset("jump-"+suffix, jump, "")
	var zone created
	c.call(http.MethodPost, base+"/zones", map[string]string{"name": "zone-" + suffix, "jump_account_id": jumpAccount}, http.StatusCreated, &zone)
	zoned, _ := asset("inner-"+suffix, inner, zone.ID)
	direct, _ := asset("direct-"+suffix, inner, "")
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e zone " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{user}}, "targets": map[string]any{"assets": []string{zoned, direct}}},
		http.StatusCreated, nil)

	cl, shown, err := dial(admin + "#" + e.targetUser + "@inner-" + suffix)
	if err != nil {
		t.Fatalf("sign-in to the zone's target: %v (%q)", err, shown)
	}
	innerHost, _ := hostPort(inner)
	if out, errOut, err := run(cl, "hostname"); err != nil || strings.TrimSpace(out) != innerHost {
		t.Fatalf("through the jump host: %q %q %v", out, errOut, err)
	}
	_ = cl.Close()

	cl, shown, err = dial(admin + "#" + e.targetUser + "@direct-" + suffix)
	if err != nil {
		t.Fatalf("sign-in to the direct asset: %v (%q)", err, shown)
	}
	if out, errOut, err := run(cl, "hostname"); err == nil || !strings.Contains(errOut, "could not open a session") {
		t.Fatalf("reached without the jump host: %q %q %v", out, errOut, err)
	}
	_ = cl.Close()
}

// siteConnector covers a zone reached through a site connector (ADR-0042)
// against the real programs: the test creates a connector, starts it at
// the site with its token, and waits for the gateway to report the link.
// The site's target, on a network only the connector joins, is then
// reached through it; a destination the connector does not allow is
// refused by the connector; and a disabled connector refuses connections.
func siteConnector(t *testing.T, e env, c *console, base, user, admin, suffix, startCmd, site string,
	dial func(login string) (*ssh.Client, string, error), run func(*ssh.Client, string) (string, string, error)) {
	t.Helper()
	var made struct {
		Connector created `json:"connector"`
		Token     string  `json:"token"`
	}
	c.call(http.MethodPost, base+"/connectors", map[string]string{"name": "site-" + suffix}, http.StatusCreated, &made)
	if !strings.HasPrefix(made.Token, "bcn_") {
		t.Fatal("no connector token")
	}
	start := exec.Command(startCmd) // #nosec G204 -- the e2e script's own helper
	start.Stdin = strings.NewReader(made.Token + "\n")
	if out, err := start.CombinedOutput(); err != nil {
		t.Fatalf("start the connector: %v\n%s", err, out)
	}
	var state struct {
		Connected   bool   `json:"connected"`
		Fingerprint string `json:"host_key_fingerprint"`
		Address     string `json:"seen_address"`
	}
	deadline := time.Now().Add(90 * time.Second)
	for !state.Connected {
		if time.Now().After(deadline) {
			t.Fatalf("the connector did not link: %+v", state)
		}
		time.Sleep(time.Second)
		c.call(http.MethodGet, base+"/connectors/"+made.Connector.ID, nil, http.StatusOK, &state)
	}
	if !strings.HasPrefix(state.Fingerprint, "SHA256:") || state.Address == "" {
		t.Fatalf("linked connector: %+v", state)
	}

	siteHost, sitePortText, err := net.SplitHostPort(site)
	if err != nil {
		t.Fatal(err)
	}
	sitePort, _ := strconv.Atoi(sitePortText)
	var zone created
	c.call(http.MethodPost, base+"/zones", map[string]string{"name": "site-" + suffix, "connector_id": made.Connector.ID}, http.StatusCreated, &zone)
	asset := func(name, host string, port int) string {
		t.Helper()
		var a, acct created
		c.call(http.MethodPost, base+"/assets", map[string]any{"name": name, "address": host, "platform": "linux", "zone_id": zone.ID,
			"protocols": []map[string]any{{"name": "ssh", "port": port}}}, http.StatusCreated, &a)
		c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
			http.StatusCreated, &acct)
		c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
		return a.ID
	}
	inside := asset("site-"+suffix, siteHost, sitePort)
	// The first target of the stack is not on the site's network: the
	// connector resolves its name, and refuses the address.
	outside := asset("offsite-"+suffix, e.targetHost, e.targetPort)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e site " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{user}}, "targets": map[string]any{"assets": []string{inside, outside}}},
		http.StatusCreated, nil)

	cl, shown, err := dial(admin + "#" + e.targetUser + "@site-" + suffix)
	if err != nil {
		t.Fatalf("sign-in to the site's target: %v (%q)", err, shown)
	}
	if out, errOut, err := run(cl, "hostname"); err != nil || strings.TrimSpace(out) != siteHost {
		t.Fatalf("through the connector: %q %q %v", out, errOut, err)
	}
	_ = cl.Close()

	cl, shown, err = dial(admin + "#" + e.targetUser + "@offsite-" + suffix)
	if err != nil {
		t.Fatalf("sign-in to the asset outside the site: %v (%q)", err, shown)
	}
	if out, errOut, err := run(cl, "hostname"); err == nil || !strings.Contains(errOut, "does not allow this destination") {
		t.Fatalf("a destination the connector does not allow: %q %q %v", out, errOut, err)
	}
	_ = cl.Close()

	// Disabled: no new connection, and the gateway drops the link.
	c.call(http.MethodPatch, base+"/connectors/"+made.Connector.ID, map[string]string{"status": "disabled"}, http.StatusOK, nil)
	if cl, shown, err := dial(admin + "#" + e.targetUser + "@site-" + suffix); err == nil {
		_ = cl.Close()
		t.Fatalf("connected through a disabled connector (%q)", shown)
	}
}

// accessRelay starts an access relay with startCmd, which prints the
// fingerprint of the relay's key, declares it at link, waits for the
// entry's link, then checks that an inside account cannot sign in through
// it over SSH (at sshAddr), that an external member with an authenticator
// can and runs a command on the asset, that the same member signs in to
// the console through it (at webAddr) and opens a web terminal on the
// asset while an inside session is refused there, and that a disabled
// relay closes its users at once.
func accessRelay(t *testing.T, e env, c *console, base, orgSlug, assetID, asset, suffix, startCmd, link, sshAddr, webAddr, login string,
	dial func(addr string) (*ssh.Client, string, error), run func(*ssh.Client, string) (string, string, error)) {
	t.Helper()
	out, err := exec.Command(startCmd).Output() // #nosec G204 -- the e2e script's own helper
	if err != nil {
		t.Fatalf("start the relay: %v", err)
	}
	fingerprint := strings.TrimSpace(string(out))
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		t.Fatalf("relay fingerprint: %q", fingerprint)
	}
	var relay created
	c.call(http.MethodPost, base+"/relays", map[string]string{"name": "relay-" + random(t, 4), "address": link, "host_key": fingerprint},
		http.StatusCreated, &relay)
	var state struct {
		Connected bool `json:"connected"`
		Links     []struct {
			Instance string `json:"instance"`
		} `json:"links"`
	}
	deadline := time.Now().Add(90 * time.Second)
	for !state.Connected {
		if time.Now().After(deadline) {
			t.Fatalf("the entry did not link to the relay: %+v", state)
		}
		time.Sleep(time.Second)
		c.call(http.MethodGet, base+"/relays/"+relay.ID, nil, http.StatusOK, &state)
	}

	// SSH reaches the gateway through the link, which refuses an inside
	// account like a wrong password.
	if cl, shown, err := dial(sshAddr); err == nil {
		_ = cl.Close()
		t.Fatalf("signed in through a relay as %s", login)
	} else if strings.Contains(shown, "cannot sign in from outside") {
		t.Fatalf("through the relay, the refusal tells an inside account apart: %q", shown)
	}

	// An external member, with an authenticator and a policy on the asset,
	// signs in through the relay and works on the asset.
	ext, extPassword := "e2e-ext-"+suffix, "E2e-"+random(t, 16)
	e.setPassword(t, ext, orgSlug, extPassword)
	x := &console{t: t, base: e.api}
	xs := x.login(ext, extPassword)
	var enrol struct {
		Secret string `json:"secret"`
	}
	x.call(http.MethodPost, "/me/mfa/totp", nil, http.StatusCreated, &enrol)
	xapp := &authenticator{secret: enrol.Secret}
	x.call(http.MethodPost, "/me/mfa/totp/confirm", map[string]string{"code": xapp.code(t)}, http.StatusOK, nil)
	// The admin tool makes its users administrators: an external member
	// holds no role, so it goes first.
	var bindings struct {
		Items []struct {
			ID     string  `json:"id"`
			UserID *string `json:"user_id"`
		} `json:"items"`
	}
	c.call(http.MethodGet, base+"/role-bindings?limit=200", nil, http.StatusOK, &bindings)
	for _, b := range bindings.Items {
		if b.UserID != nil && *b.UserID == xs.User.ID {
			c.call(http.MethodDelete, base+"/role-bindings/"+b.ID, nil, http.StatusNoContent, nil)
		}
	}
	c.call(http.MethodPut, base+"/members/"+xs.User.ID+"/external", map[string]bool{"external": true}, http.StatusOK, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "e2e external " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{xs.User.ID}}, "targets": map[string]any{"assets": []string{assetID}}},
		http.StatusCreated, nil)
	extLogin := ext + "#" + e.targetUser + "@" + asset
	cl, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
		User: extLogin,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i, q := range qs {
				if strings.HasPrefix(q, "Password") {
					out[i] = extPassword
				} else {
					out[i] = xapp.code(t)
				}
			}
			return out, nil
		})},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
		Timeout:         20 * time.Second,
	})
	if err != nil {
		t.Fatalf("external member through the relay: %v", err)
	}
	if out, _, err := run(cl, "echo through-the-relay-"+suffix); err != nil || !strings.Contains(out, "through-the-relay-"+suffix) {
		t.Fatalf("command through the relay: %v %q", err, out)
	}
	_ = cl.Close()
	// Marked internal again, they no longer sign in through it.
	c.call(http.MethodPut, base+"/members/"+xs.User.ID+"/external", map[string]bool{"external": false}, http.StatusOK, nil)
	if _, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
		User: extLogin,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = extPassword
			}
			return out, nil
		})},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
		Timeout:         20 * time.Second,
	}); err == nil {
		t.Fatal("an internal member signed in through the relay")
	}
	// HTTPS ends at the entry: the console's page comes back.
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // the development certificate of the relay's name
	relayWeb(t, c, client, webAddr, base, xs.User.ID, ext, extPassword, xapp, e.targetUser, asset, suffix)
	get := func(path string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+webAddr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Bastion-Entry", "forged")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s through the relay: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, string(b), resp.Header
	}
	if code, _, h := get("/"); code != http.StatusOK || !strings.Contains(h.Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("console through the relay: %d %v", code, h)
	}
	// A marker the user sends is replaced by the entry's: no session, and
	// what is not open through a relay stays closed.
	if code, body, _ := get("/api/v1/auth/session"); code != http.StatusUnauthorized || !strings.Contains(body, "UNAUTHENTICATED") {
		t.Fatalf("API through the relay: %d %s", code, body)
	}
	if code, body, _ := get("/api/v1/system/license"); code != http.StatusForbidden || !strings.Contains(body, "RELAY_REFUSED") {
		t.Fatalf("API through the relay: %d %s", code, body)
	}

	// Disabled: the entry drops the link, and the relay closes its users.
	c.call(http.MethodPatch, base+"/relays/"+relay.ID, map[string]string{"status": "disabled"}, http.StatusOK, nil)
	deadline = time.Now().Add(90 * time.Second)
	for {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", sshAddr)
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, rerr := conn.Read(make([]byte, 1))
			_ = conn.Close()
			var ne net.Error
			if rerr != nil && (!errors.As(rerr, &ne) || !ne.Timeout()) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the relay still carries users after it was disabled")
		}
		time.Sleep(2 * time.Second)
	}
}

// relayWeb signs ext in to the console through the relay at webAddr, with
// their code, as their browser would: the session sees their targets and
// opens a web terminal on account@asset through the relay; an inside
// session and the operations of administrators are refused there.
func relayWeb(t *testing.T, c *console, client *http.Client, webAddr, base, extID, ext, extPassword string, app *authenticator,
	account, asset, suffix string) {
	t.Helper()
	c.call(http.MethodPut, base+"/members/"+extID+"/external", map[string]bool{"external": true}, http.StatusOK, nil)
	origin := "https://" + webAddr
	inside := *c
	inside.base, inside.client = origin, client
	inside.call(http.MethodGet, "/auth/session", nil, http.StatusUnauthorized, nil)

	x := &console{t: t, base: origin, client: client}
	if s := x.login(ext, extPassword); s.MFAState != "verify" {
		t.Fatalf("through the relay: state %q", s.MFAState)
	}
	var s sessionInfo
	x.call(http.MethodPost, "/auth/mfa/verify", map[string]string{"code": app.code(t)}, http.StatusOK, &s)
	x.csrf = s.CSRF
	var targets struct {
		Assets []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	x.call(http.MethodGet, base+"/my-targets", nil, http.StatusOK, &targets)
	if len(targets.Assets) != 1 || targets.Assets[0].Name != asset {
		t.Fatalf("targets through the relay: %+v", targets)
	}
	x.call(http.MethodGet, base+"/assets", nil, http.StatusForbidden, nil)

	var ticket struct {
		Ticket string `json:"ticket"`
	}
	x.call(http.MethodPost, base+"/terminal-tickets", map[string]string{"account": account, "asset": asset}, http.StatusCreated, &ticket)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://"+webAddr+"/terminal/ws", &websocket.DialOptions{HTTPClient: client,
		HTTPHeader: http.Header{"Origin": {origin}}})
	if err != nil {
		t.Fatalf("web terminal through the relay: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	start, _ := json.Marshal(map[string]any{"type": "start", "ticket": ticket.Ticket, "cols": 100, "rows": 30})
	if err := ws.Write(ctx, websocket.MessageText, start); err != nil {
		t.Fatal(err)
	}
	line := "echo web-through-the-relay-" + suffix
	result := strings.TrimPrefix(line, "echo ")
	var shown strings.Builder
	typed := false
	for strings.Count(shown.String(), result) < 2 {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("web terminal through the relay: %v (shown %q)", err, shown.String())
		}
		if typ == websocket.MessageText {
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			if m["type"] != "ready" {
				t.Fatalf("web terminal through the relay: %v", m)
			}
			continue
		}
		shown.Write(data)
		if !typed && (strings.Contains(shown.String(), "$ ") || strings.Contains(shown.String(), "# ")) {
			typed = true
			for _, k := range line + "\r" {
				if err := ws.Write(ctx, websocket.MessageBinary, []byte(string(k))); err != nil {
					t.Fatal(err)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
	x.call(http.MethodPost, "/auth/logout", nil, http.StatusNoContent, nil)
}
