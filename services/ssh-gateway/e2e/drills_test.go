// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Failure drills (ADR-0039): on a stack with two control planes and two
// SSH gateways (compose.ha.yaml), each drill loses one component while
// sessions are open and measures what users see. It runs only through
// scripts/ha-drills.sh, which sets BASTION_E2E_COMPOSE; each measure is
// logged with the prefix "measured:".

// drill is the set-up shared by the drills: a user with an app, an asset
// and a policy, reached through either gateway.
type drill struct {
	t        *testing.T
	e        env
	compose  string
	gw2      string
	c        *console
	app      *authenticator
	base     string
	login    string
	password string
	userID   string
	// suffix names this run's fixtures, asset its SSH target: the
	// organization may hold other runs' (Community's one, ADR-0113).
	suffix, asset string
}

func newDrill(t *testing.T) *drill {
	t.Helper()
	e := loadEnv(t)
	d := &drill{t: t, e: e, compose: os.Getenv("BASTION_E2E_COMPOSE"), gw2: os.Getenv("BASTION_E2E_SSH2")}
	if d.compose == "" || e.web == "" {
		t.Skip("failure drills: run scripts/ha-drills.sh")
	}
	suffix := random(t, 4)
	admin, password := "drill-"+suffix, "Drill-"+random(t, 16)
	orgSlug := "drill-" + suffix
	e.setPassword(t, admin, "system", password)
	// The console's address reaches both control planes.
	c := &console{t: t, base: e.web}
	c.login(admin, password)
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
	e.importLicense(c)
	orgSlug = e.organization(c, orgSlug, "Drill "+suffix)
	e.setPassword(t, admin, orgSlug, password)
	c.login(admin, password)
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
	for _, o := range orgs.Items {
		if o.Slug == orgSlug {
			d.base = "/orgs/" + o.ID
		}
	}
	if d.base == "" {
		t.Fatalf("organization %s not listed", orgSlug)
	}
	asset := "drill-" + suffix
	d.suffix, d.asset = suffix, asset
	var a, acct created
	c.call(http.MethodPost, d.base+"/assets", map[string]any{"name": asset, "address": e.targetHost, "platform": "linux",
		"protocols": []map[string]any{{"name": "ssh", "port": e.targetPort}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, d.base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, d.base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
	c.call(http.MethodPost, d.base+"/access-policies", map[string]any{"name": "drill " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{verified.User.ID}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, nil)
	d.c, d.app, d.login, d.password, d.userID = c, app, admin+"#"+e.targetUser+"@"+asset, password, verified.User.ID
	return d
}

// run runs a Compose command (kill, start…) of the stack.
func (d *drill) run(args string) {
	d.t.Helper()
	out, err := exec.Command("sh", "-c", d.compose+" "+args).CombinedOutput() // #nosec G204 -- test of a local stack
	if err != nil {
		d.t.Fatalf("%s: %v\n%s", args, err, out)
	}
}

func (d *drill) measured(format string, args ...any) {
	d.t.Helper()
	d.t.Logf("measured: "+format, args...)
}

// dial signs in through the gateway at addr.
func (d *drill) dial(addr string) (*ssh.Client, error) {
	return d.dialCode(addr, d.app.code(d.t))
}

// timedDial signs in and measures it, without the wait for a fresh code
// of the app.
func (d *drill) timedDial(addr string) (time.Duration, error) {
	code := d.app.code(d.t)
	start := time.Now()
	cl, err := d.dialCode(addr, code)
	if err == nil {
		_ = cl.Close()
	}
	return time.Since(start), err
}

func (d *drill) dialCode(addr, code string) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: d.login,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i, q := range qs {
				if strings.HasPrefix(q, "Password") {
					out[i] = d.password
				} else {
					out[i] = code
				}
			}
			return out, nil
		})},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
		Timeout:         60 * time.Second,
	})
}

// shell is an interactive session at the target.
type shell struct {
	d      *drill
	cl     *ssh.Client
	in     io.Writer
	shown  *syncBuilder
	closed chan struct{}
	at     time.Time // when the channel closed, once closed is
}

func (d *drill) shell(addr string) *shell {
	d.t.Helper()
	cl, err := d.dial(addr)
	if err != nil {
		d.t.Fatalf("sign-in through %s: %v", addr, err)
	}
	sess, err := cl.NewSession()
	if err != nil {
		d.t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		d.t.Fatal(err)
	}
	in, err := sess.StdinPipe()
	if err != nil {
		d.t.Fatal(err)
	}
	s := &shell{d: d, cl: cl, in: in, shown: &syncBuilder{}, closed: make(chan struct{})}
	sess.Stdout = s.shown
	if err := sess.Shell(); err != nil {
		d.t.Fatal(err)
	}
	go func() {
		_ = sess.Wait()
		s.at = time.Now()
		close(s.closed)
	}()
	d.t.Cleanup(func() { _ = cl.Close() })
	if !s.wait("$ ", 1, 20*time.Second) {
		d.t.Fatalf("no prompt: %q", s.shown.String())
	}
	return s
}

func (s *shell) wait(what string, times int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if strings.Count(s.shown.String(), what) >= times {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// echo types a command and reports how long its output took, or false.
func (s *shell) echo(word string) (time.Duration, bool) {
	start := time.Now()
	if _, err := s.in.Write([]byte("echo " + word + "\r")); err != nil {
		return 0, false
	}
	ok := s.wait(word, 2, 20*time.Second) // echoed, then printed
	return time.Since(start), ok
}

// open is the open connection of the drill's user, through the console.
type connectionInfo struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	Reason     string  `json:"reason"`
	LastSeenAt *string `json:"last_seen_at"`
}

func (d *drill) connections() []connectionInfo {
	d.t.Helper()
	var page struct {
		Items []connectionInfo `json:"items"`
	}
	d.c.call(http.MethodGet, d.base+"/connections?limit=100", nil, http.StatusOK, &page)
	return page.Items
}

func (d *drill) ready(url string, within time.Duration) (time.Duration, bool) {
	start := time.Now()
	for time.Since(start) < within {
		resp, err := http.Get(url) // #nosec G107 -- test of a local stack
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return time.Since(start), true
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start), false
}

func TestFailureDrills(t *testing.T) {
	if os.Getenv("BASTION_E2E_SSH2") == "" {
		t.Skip("failure drills: run scripts/ha-drills.sh")
	}
	d := newDrill(t)
	t.Run("control plane replica lost", d.controlPlaneLost)
	t.Run("SSH gateway replica lost", d.gatewayLost)
	t.Run("PostgreSQL lost", d.postgresLost)
	t.Run("database gateway replica lost", d.dbGatewayLost)
	t.Run("PostgreSQL lost, database session open", d.postgresLostDatabaseSession)
	t.Run("NATS lost", d.natsLost)
	t.Run("object storage lost", d.objectStorageLost)
	t.Run("OpenBao lost", d.openBaoLost)
	t.Run("OpenBao lost while replicas restart", d.openBaoLostAtStart)
	t.Run("SSH gateway cut off from the control planes", d.gatewayCutOffFromControlPlanes)
	t.Run("SSH gateway stopped with a session open", d.gatewayDrained)
	t.Run("SSH gateway restarted with recordings", d.gatewayRestartedWithRecordings)
	t.Run("machine restarted", d.stackRestarted)
	t.Run("restored from a backup", d.restoredFromBackup)
}

// readiness is what the first control plane's /readyz answers.
type readiness struct {
	code   int
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

func (d *drill) readiness() readiness {
	d.t.Helper()
	var r readiness
	resp, err := http.Get(d.e.api + "/readyz") // #nosec G107 -- test of a local stack
	if err != nil {
		d.t.Fatalf("readyz: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	r.code = resp.StatusCode
	_ = json.NewDecoder(resp.Body).Decode(&r)
	return r
}

// degraded waits until the control plane reports check failed and stays
// ready (ADR-0048), and checks that both SSH gateways stay ready too.
func (d *drill) degraded(check string) {
	d.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		r := d.readiness()
		if r.Checks[check] == "failed" {
			if r.code != http.StatusOK || r.Status != "degraded" {
				d.t.Fatalf("control plane without %s: %d %+v, want 200 degraded", check, r.code, r)
			}
			d.measured("control plane /readyz: %d %s, %s failed: it stays in the load balancer", r.code, r.Status, check)
			break
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("the control plane does not report %s: %+v", check, r)
		}
		time.Sleep(time.Second)
	}
	for _, gw := range []string{"ssh-gateway", "ssh-gateway-2"} {
		if out, err := exec.Command("sh", "-c", d.compose+" exec -T "+gw+" service healthcheck").CombinedOutput(); err != nil { // #nosec G204 -- test of a local stack
			d.t.Fatalf("%s not ready without %s: %v %s", gw, check, err, out)
		}
	}
	d.measured("both SSH gateways: ready")
}

// newest is the newest connection of the drill's user with the status.
func (d *drill) newest(status string) string {
	d.t.Helper()
	for _, c := range d.connections() { // newest first
		if c.Status == status {
			return c.ID
		}
	}
	d.t.Fatalf("no %s connection", status)
	return ""
}

// recordingsOf lists the statuses of a connection's recordings.
func (d *drill) recordingsOf(id string) []string {
	d.t.Helper()
	var recs struct {
		Items []struct {
			Status string `json:"status"`
		} `json:"items"`
	}
	d.c.call(http.MethodGet, d.base+"/connections/"+id+"/recordings", nil, http.StatusOK, &recs)
	out := make([]string, len(recs.Items))
	for i, r := range recs.Items {
		out[i] = r.Status
	}
	return out
}

// NATS is stopped: nothing needs it yet (audit events are not relayed
// through JetStream yet), so nothing changes for users, and no replica
// leaves the load balancer.
func (d *drill) natsLost(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.e.gateway)
	d.run("stop nats")
	t.Cleanup(func() { d.run("start nats") })
	d.degraded("nats")
	if took, ok := s.echo("nats-lost-1"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session: answered in %s", took.Round(time.Millisecond))
	}
	if took, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("new SSH sign-in without NATS: %v", err)
	} else {
		d.measured("new SSH sign-in: succeeded in %s", took.Round(time.Millisecond))
	}
	start := time.Now()
	d.c.call(http.MethodGet, d.base+"/connections?limit=1", nil, http.StatusOK, nil)
	d.measured("console request: answered in %s", time.Since(start).Round(time.Millisecond))
	d.run("start nats")
	if r := d.waitReady(time.Minute); r.Checks["nats"] != "ok" {
		t.Fatalf("after NATS's start: %+v", r)
	}
}

// waitReady waits until the control plane is ready with every check ok.
func (d *drill) waitReady(within time.Duration) readiness {
	d.t.Helper()
	start := time.Now()
	for {
		r := d.readiness()
		if r.code == http.StatusOK && r.Status == "ready" {
			d.measured("control plane /readyz back to ready %s later", time.Since(start).Round(time.Second))
			return r
		}
		if time.Since(start) > within {
			d.t.Fatalf("control plane not ready again: %d %+v", r.code, r)
		}
		time.Sleep(time.Second)
	}
}

// Object storage is stopped: sessions go on and new ones open, each
// channel recorded to the gateway's disk; a recording that cannot be
// uploaded is retried in the background (ADR-0048) and reported as stored
// once object storage is back.
func (d *drill) objectStorageLost(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.e.gateway)
	id := d.newest("active")
	d.run("stop seaweedfs")
	t.Cleanup(func() { d.run("start seaweedfs") })
	stopped := time.Now()
	d.degraded("s3")
	if took, ok := s.echo("s3-lost-1"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session: answered in %s", took.Round(time.Millisecond))
	}
	if took, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("new SSH sign-in without object storage: %v", err)
	} else {
		d.measured("new SSH sign-in: succeeded in %s", took.Round(time.Millisecond))
	}
	// The shell's channel ends: its recording cannot be uploaded.
	_, _ = s.in.Write([]byte("exit\r"))
	select {
	case <-s.closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the shell did not end")
	}
	ended := time.Now()
	time.Sleep(30 * time.Second) // the quick attempts fail meanwhile
	if got := d.recordingsOf(id); len(got) != 0 {
		t.Fatalf("recording reported while object storage is down: %v", got)
	}
	d.measured("recording of the channel ended %s after the stop: not reported yet, upload pending",
		ended.Sub(stopped).Round(time.Second))
	d.run("start seaweedfs")
	restarted := time.Now()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		got := d.recordingsOf(id)
		if len(got) == 1 {
			if got[0] != "stored" {
				t.Fatalf("recording %s after object storage came back", got[0])
			}
			d.measured("recording stored and reported %s after object storage's start (%s after the channel ended)",
				time.Since(restarted).Round(time.Second), time.Since(ended).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recording not reported after object storage came back")
		}
		time.Sleep(2 * time.Second)
	}
	d.waitReady(time.Minute)
}

// OpenBao stops answering (paused, so that it is unreachable without
// restarting; a restart is part of the "machine restarted" drill).
// Open sessions go on; what needs a secret or a recording key fails
// closed: new sign-ins and new channels. Once it answers again,
// everything works again.
func (d *drill) openBaoLost(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.e.gateway)
	d.run("pause openbao")
	t.Cleanup(func() { _ = exec.Command("sh", "-c", d.compose+" unpause openbao").Run() }) // #nosec G204 -- test of a local stack; already unpaused when the drill went through
	paused := time.Now()
	d.degraded("openbao")
	if took, ok := s.echo("bao-lost-1"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session: answered in %s", took.Round(time.Millisecond))
	}
	if took, err := d.timedDial(d.gw2); err == nil {
		t.Fatal("a sign-in succeeded without OpenBao: the target's credential cannot be unwrapped")
	} else {
		d.measured("new SSH sign-in: refused in %s (%v)", took.Round(time.Millisecond), err)
	}
	start := time.Now()
	if sess, err := s.cl.NewSession(); err == nil {
		_, err = sess.Output("echo new-channel")
		if err == nil {
			t.Fatal("a new channel ran without a recording key")
		}
		d.measured("new channel in the open connection: refused in %s", time.Since(start).Round(time.Millisecond))
	} else {
		d.measured("new channel in the open connection: refused in %s (%v)", time.Since(start).Round(time.Millisecond), err)
	}
	start = time.Now()
	d.c.call(http.MethodGet, d.base+"/connections?limit=1", nil, http.StatusOK, nil)
	d.measured("console request: answered in %s", time.Since(start).Round(time.Millisecond))
	if took, ok := s.echo("bao-lost-2"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session, after the refusals: answered in %s", took.Round(time.Millisecond))
	}
	d.run("unpause openbao")
	unpaused := time.Now()
	d.measured("OpenBao unreachable for %s", unpaused.Sub(paused).Round(time.Second))
	deadline := time.Now().Add(2 * time.Minute)
	for {
		took, err := d.timedDial(d.gw2)
		if err == nil {
			d.measured("new SSH sign-in succeeded %s after OpenBao answered again (sign-in took %s)",
				time.Since(unpaused).Round(time.Second), took.Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no sign-in after OpenBao came back: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	d.waitReady(time.Minute)
}

// One control plane is killed: open sessions go on; sign-ins, through the
// gateway and the console, go to the other one.
func (d *drill) controlPlaneLost(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.e.gateway)
	d.run("kill controlplane")
	t.Cleanup(func() { d.run("start controlplane") })
	killed := time.Now()
	if took, ok := s.echo("cp-lost-1"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session, command right after the kill: answered in %s", took.Round(time.Millisecond))
	}
	for i := range 2 {
		took, err := d.timedDial(d.e.gateway)
		if err != nil {
			t.Fatalf("new SSH sign-in with one control plane down: %v (after %s)", err, took)
		}
		d.measured("new SSH sign-in %d, %s after the kill: succeeded in %s", i+1, time.Since(killed).Round(time.Second), took.Round(time.Millisecond))
	}
	start := time.Now()
	d.c.call(http.MethodGet, "/auth/session", nil, http.StatusOK, nil)
	d.measured("console request: answered in %s", time.Since(start).Round(time.Millisecond))
	if took, ok := s.echo("cp-lost-2"); !ok {
		t.Fatalf("the open session stopped answering: %q", s.shown.String())
	} else {
		d.measured("open session, command after the sign-ins: answered in %s", took.Round(time.Millisecond))
	}
	d.run("start controlplane")
	if took, ok := d.ready(d.e.api+"/readyz", 2*time.Minute); !ok {
		t.Fatal("the control plane did not come back")
	} else {
		d.measured("killed control plane ready again %s after its start", took.Round(time.Millisecond))
	}
}

// One gateway is killed: its sessions drop, the other gateway's go on and
// take new sign-ins; the lost connections are ended by the control plane.
func (d *drill) gatewayLost(t *testing.T) {
	d.t, d.c.t = t, t
	lost, kept := d.shell(d.e.gateway), d.shell(d.gw2)
	var lostID string
	for _, c := range d.connections() {
		if c.Status == "active" {
			lostID = c.ID // newest first: the first opened is listed second
		}
	}
	d.run("kill ssh-gateway")
	t.Cleanup(func() { d.run("start ssh-gateway") })
	killed := time.Now()
	select {
	case <-lost.closed:
		d.measured("session on the killed gateway: closed for the client %s after the kill", time.Since(killed).Round(time.Millisecond))
	case <-time.After(30 * time.Second):
		t.Fatal("the session on the killed gateway stayed open for the client")
	}
	if took, ok := kept.echo("gw-lost-1"); !ok {
		t.Fatalf("the other gateway's session stopped answering: %q", kept.shown.String())
	} else {
		d.measured("session on the other gateway: answered in %s", took.Round(time.Millisecond))
	}
	if took, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("new sign-in on the other gateway: %v", err)
	} else {
		d.measured("new SSH sign-in on the other gateway: succeeded in %s", took.Round(time.Millisecond))
	}

	// The console shows the lost connection open until the control plane
	// ends it (BASTION_CONNECTION_LOST_AFTER, shortened by the drill).
	deadline := time.Now().Add(6 * time.Minute)
	for {
		var got connectionInfo
		for _, c := range d.connections() {
			if c.ID == lostID {
				got = c
			}
		}
		if got.Status == "failed" && got.Reason == "gateway_lost" {
			d.measured("lost connection ended by the control plane (gateway_lost) %s after the kill", time.Since(killed).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the lost connection was not ended: %+v", got)
		}
		time.Sleep(5 * time.Second)
	}
	d.run("start ssh-gateway")
	if took, ok := d.ready(d.e.web+"/healthz", time.Minute); ok {
		d.measured("console reachable after the gateway's start: %s", took.Round(time.Millisecond))
	}
}

// PostgreSQL is stopped: open sessions stay open, but a command line that
// cannot be recorded ends its channel (fail closed, ADR-0025); new
// sign-ins are refused. Once it is back, sign-ins work again, and the
// session's end and recording, which could not be reported meanwhile, are
// recorded late.
func (d *drill) postgresLost(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.gw2)
	var open string
	for _, c := range d.connections() {
		if c.Status == "active" {
			open = c.ID
		}
	}
	d.run("stop postgres")
	t.Cleanup(func() { d.run("start postgres") })
	stopped := time.Now()
	if took, err := d.timedDial(d.gw2); err == nil {
		t.Fatal("a sign-in succeeded without the database")
	} else {
		d.measured("new SSH sign-in while PostgreSQL is down: refused in %s (%v)", took.Round(time.Millisecond), err)
	}
	time.Sleep(20 * time.Second) // heartbeats fail meanwhile
	select {
	case <-s.closed:
		t.Fatalf("the idle session was closed %s after PostgreSQL stopped", time.Since(stopped).Round(time.Second))
	default:
		d.measured("idle session: still open %s after PostgreSQL stopped", time.Since(stopped).Round(time.Second))
	}
	typed := time.Now()
	if _, ok := s.echo("pg-lost-1"); ok {
		t.Fatalf("a command line that could not be recorded showed its output: %q", s.shown.String())
	}
	select {
	case <-s.closed:
		d.measured("first command line while PostgreSQL is down: output withheld, channel closed %s after it was typed",
			s.at.Sub(typed).Round(time.Millisecond))
	case <-time.After(30 * time.Second):
		t.Fatalf("the session neither showed the output nor closed: %q", s.shown.String())
	}
	d.run("start postgres")
	restarted := time.Now()
	if took, ok := d.ready(d.e.api+"/readyz", 3*time.Minute); !ok {
		t.Fatal("the control plane did not become ready again")
	} else {
		d.measured("control plane ready %s after PostgreSQL's start (down for %s)", took.Round(time.Millisecond), restarted.Sub(stopped).Round(time.Second))
	}
	if took, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("no sign-in once the control plane was ready again: %v", err)
	} else {
		d.measured("new SSH sign-in once the control plane was ready again: succeeded in %s", took.Round(time.Millisecond))
	}

	// The recording of the closed channel is reported late, within the
	// gateway's 30 s between retries; the connection itself stayed open.
	deadline := time.Now().Add(2 * time.Minute)
	for {
		var recs struct {
			Items []struct {
				Status string `json:"status"`
			} `json:"items"`
		}
		d.c.call(http.MethodGet, d.base+"/connections/"+open+"/recordings", nil, http.StatusOK, &recs)
		if len(recs.Items) == 1 {
			d.measured("closed channel's recording (%s) reported %s after the control plane was ready",
				recs.Items[0].Status, time.Since(restarted).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording not reported: %+v", recs.Items)
		}
		time.Sleep(5 * time.Second)
	}
	for _, c := range d.connections() {
		if c.ID == open {
			d.measured("its connection after the outage: %s, reported by its gateway again", c.Status)
			if c.Status != "active" {
				t.Fatalf("connection: %+v", c)
			}
		}
	}
}
