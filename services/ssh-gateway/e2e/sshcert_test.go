// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// certLab is the lab of the SSH certificates (ADR-0120), which
// scripts/ssh-cert-lab.sh describes in its environment.
type certLab struct {
	targets    []certTarget // prepared by the setup script
	unprepared certTarget   // never prepared
	shell      string       // runs a command on a target: the service and the command are appended
	panic      string       // the break-glass panic command: the subcommand and its flags are appended
	seal       string       // seals OpenBao
	unseal     string       // unseals OpenBao (restarts it, with its static key in the lab)
}

type certTarget struct {
	service, host string
	port          int
}

func parseCertTarget(t *testing.T, s string) certTarget {
	t.Helper()
	service, addr, ok := strings.Cut(s, "=")
	host, port, err := net.SplitHostPort(addr)
	if !ok || err != nil {
		t.Fatalf("certificate target %q: want service=host:port", s)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("certificate target %q: %v", s, err)
	}
	return certTarget{service: service, host: host, port: p}
}

func loadCertLab(t *testing.T) certLab {
	t.Helper()
	l := certLab{
		shell:  os.Getenv("BASTION_E2E_CERT_SHELL"),
		panic:  os.Getenv("BASTION_E2E_PANIC_CMD"),
		seal:   os.Getenv("BASTION_E2E_SEAL_CMD"),
		unseal: os.Getenv("BASTION_E2E_UNSEAL_CMD"),
	}
	targets, unprepared := os.Getenv("BASTION_E2E_CERT_TARGETS"), os.Getenv("BASTION_E2E_CERT_UNPREPARED")
	if targets == "" || unprepared == "" || l.shell == "" || l.panic == "" || l.seal == "" || l.unseal == "" {
		t.Skip("SSH certificate lab: run scripts/ssh-cert-lab.sh against a running stack")
	}
	for s := range strings.SplitSeq(targets, ",") {
		l.targets = append(l.targets, parseCertTarget(t, s))
	}
	l.unprepared = parseCertTarget(t, unprepared)
	return l
}

func shellRun(t *testing.T, command string, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-c", command + ` "$@"`, "sh"}, args...)...) // #nosec G204 -- test of a local stack, commands from the lab script
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestSSHCertificatesThroughTheGateway: the organization's authority is
// created, its setup script (served without a session) prepares servers
// of several distributions, twice, and the gateway signs in on them with
// certificates only: no password, no key on the servers. A server that
// never ran the script refuses the certificate. A targeted freeze, the
// full freeze and a sealed OpenBao each stop new connections before any
// certificate is issued; once lifted, connections work again.
func TestSSHCertificatesThroughTheGateway(t *testing.T) {
	e := loadEnv(t)
	lab := loadCertLab(t)
	suffix := random(t, 4)
	admin, password := "cert-"+suffix, "Cert-"+random(t, 16)

	// An installation administrator with an authenticator app, member of
	// the organization the test works in.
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
	e.importLicense(c)
	orgSlug := e.organization(c, "cert-"+suffix, "Certificates "+suffix)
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
	org := ""
	for _, o := range orgs.Items {
		if o.Slug == orgSlug {
			org = o.ID
		}
	}
	if org == "" {
		t.Fatalf("organization %s not listed", orgSlug)
	}
	base := "/orgs/" + org

	// The authority: created once, the same afterwards.
	type authority struct {
		PublicKey   string `json:"public_key"`
		SHA256      string `json:"sha256"`
		SetupScript string `json:"setup_script"`
		Created     bool   `json:"created"`
	}
	var ca, again authority
	c.call(http.MethodPost, base+"/ssh-ca", nil, http.StatusOK, &ca)
	c.call(http.MethodPost, base+"/ssh-ca", nil, http.StatusOK, &again)
	if !strings.HasPrefix(ca.PublicKey, "ssh-ed25519 ") || again.PublicKey != ca.PublicKey || again.Created {
		t.Fatalf("authority: %+v, then %+v", ca, again)
	}
	c.call(http.MethodGet, base+"/ssh-ca", nil, http.StatusOK, &again)
	if again.PublicKey != ca.PublicKey || again.SHA256 != ca.SHA256 {
		t.Fatalf("authority read back: %+v, want %+v", again, ca)
	}

	// The script, as `curl … | sudo sh` gets it: no session.
	resp, err := http.Get(e.api + "/api/v1/ssh-ca/" + org + "/setup.sh") //nolint:noctx // test of a local stack
	if err != nil {
		t.Fatal(err)
	}
	script, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(script) != ca.SetupScript || !strings.Contains(ca.SetupScript, ca.PublicKey) {
		t.Fatalf("setup script: %d\n%s", resp.StatusCode, script)
	}

	// Each server, twice: the second run changes nothing.
	for _, tg := range lab.targets {
		out, err := shellRun(t, lab.shell, bytes.NewReader(script), tg.service, "sh")
		if err != nil || !strings.Contains(out, "authority added") || !strings.Contains(out, ca.SHA256) {
			t.Fatalf("%s: setup script: %v\n%s", tg.service, err, out)
		}
		out, err = shellRun(t, lab.shell, bytes.NewReader(script), tg.service, "sh")
		if err != nil || !strings.Contains(out, "already in") {
			t.Fatalf("%s: setup script run again: %v\n%s", tg.service, err, out)
		}
		t.Logf("%s prepared:\n%s", tg.service, out)
	}

	// Each server, its accounts root and deploy, of type certificate; one
	// policy for all.
	type labAsset struct {
		certTarget
		id, name string
	}
	var assets []labAsset
	var ids []string
	for _, tg := range append(append([]certTarget{}, lab.targets...), lab.unprepared) {
		name := tg.service + "-" + suffix
		var a created
		c.call(http.MethodPost, base+"/assets", map[string]any{"name": name, "address": tg.host, "platform": "linux",
			"protocols": []map[string]any{{"name": "ssh", "port": tg.port}}}, http.StatusCreated, &a)
		for _, u := range []string{"root", "deploy"} {
			c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": u, "credential_type": "certificate"},
				http.StatusCreated, nil)
		}
		assets = append(assets, labAsset{certTarget: tg, id: a.ID, name: name})
		ids = append(ids, a.ID)
	}
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "certificates " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{verified.User.ID}}, "targets": map[string]any{"assets": ids}},
		http.StatusCreated, nil)
	prepared, unprepared := assets[:len(lab.targets)], assets[len(lab.targets)]

	// whoami signs in through the gateway as account@asset and runs id -un.
	whoami := func(account, asset string) (string, error) {
		t.Helper()
		cl, err := ssh.Dial("tcp", e.gateway, &ssh.ClientConfig{
			User: admin + "#" + account + "@" + asset,
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				out := make([]string, len(qs))
				for i, q := range qs {
					if strings.HasPrefix(q, "Password") {
						out[i] = password
					} else {
						out[i] = app.code(t)
					}
				}
				return out, nil
			})},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
			Timeout:         30 * time.Second,
		})
		if err != nil {
			return "", err
		}
		defer func() { _ = cl.Close() }()
		sess, err := cl.NewSession()
		if err != nil {
			return "", err
		}
		defer func() { _ = sess.Close() }()
		out, err := sess.Output("id -un")
		return strings.TrimSpace(string(out)), err
	}
	signIn := func(account string, a labAsset) {
		t.Helper()
		if got, err := whoami(account, a.name); err != nil || got != account {
			t.Fatalf("%s@%s: %q %v", account, a.service, got, err)
		}
	}
	refused := func(what, account string, a labAsset) {
		t.Helper()
		if got, err := whoami(account, a.name); err == nil {
			t.Fatalf("%s: %s@%s signed in (%q)", what, account, a.service, got)
		} else {
			t.Logf("%s: %s@%s refused: %v", what, account, a.service, err)
		}
	}

	for _, a := range prepared {
		signIn("root", a)
		signIn("deploy", a)
	}
	refused("server never prepared", "root", unprepared)

	first := prepared[0]
	// A targeted freeze of the asset: refused, the others still open.
	var freeze created
	c.call(http.MethodPost, base+"/freezes", map[string]any{"scope": "asset", "asset_id": first.id, "reason": "certificate lab " + suffix,
		"code": app.code(t)}, http.StatusCreated, &freeze)
	refused("asset frozen", "root", first)
	if len(prepared) > 1 {
		signIn("root", prepared[1])
	}
	c.call(http.MethodPost, base+"/freezes/"+freeze.ID+"/lift", map[string]any{"reason": "certificate lab " + suffix, "code": app.code(t)},
		http.StatusOK, nil)
	signIn("root", first)

	// The full freeze, by the break-glass command: everything refused.
	if out, err := shellRun(t, lab.panic, nil, "freeze", "--reason", "certificate lab "+suffix); err != nil {
		t.Fatalf("panic freeze: %v\n%s", err, out)
	}
	lifted := false
	t.Cleanup(func() {
		if !lifted {
			_, _ = shellRun(t, lab.panic, nil, "lift", "--reason", "certificate lab "+suffix+" cleanup")
		}
	})
	refused("installation frozen", "root", first)
	if out, err := shellRun(t, lab.panic, nil, "lift", "--reason", "certificate lab "+suffix); err != nil {
		t.Fatalf("panic lift: %v\n%s", err, out)
	}
	lifted = true
	// Console sessions were revoked by the freeze; the gateway asks again.
	signIn("root", first)

	// OpenBao sealed: no certificate, no connection.
	if out, err := shellRun(t, lab.seal, nil); err != nil {
		t.Fatalf("seal OpenBao: %v\n%s", err, out)
	}
	unsealed := false
	t.Cleanup(func() {
		if !unsealed {
			_, _ = shellRun(t, lab.unseal, nil)
		}
	})
	refused("OpenBao sealed", "root", first)
	if out, err := shellRun(t, lab.unseal, nil); err != nil {
		t.Fatalf("unseal OpenBao: %v\n%s", err, out)
	}
	unsealed = true
	deadline := time.Now().Add(2 * time.Minute)
	for {
		got, err := whoami("root", first.name)
		if err == nil && got == "root" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no connection once OpenBao was unsealed: %q %v", got, err)
		}
		time.Sleep(3 * time.Second)
	}
}
