// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSSHKeyAndMenu signs in with a registered key and the code of the app,
// straight to a target and through the terminal menu, until the key is
// removed (ADR-0161).
func TestSSHKeyAndMenu(t *testing.T) {
	e := loadEnv(t)
	suffix := random(t, 4)
	admin, password := "e2e-key-"+suffix, "E2e-"+random(t, 16)

	// An administrator with an app, member of the organization main.
	e.setPassword(t, admin, "main", password)
	c := &console{t: t, base: e.api}
	c.login(admin, password)
	var enrol struct {
		Secret string `json:"secret"`
	}
	c.call(http.MethodPost, "/me/mfa/totp", nil, http.StatusCreated, &enrol)
	app := &authenticator{secret: enrol.Secret}
	var confirmed struct {
		Session sessionInfo `json:"session"`
	}
	c.call(http.MethodPost, "/me/mfa/totp/confirm", map[string]string{"code": app.code(t)}, http.StatusOK, &confirmed)
	c.csrf = confirmed.Session.CSRF
	var orgs struct {
		Items []created `json:"items"`
	}
	c.call(http.MethodGet, "/orgs", nil, http.StatusOK, &orgs)
	if len(orgs.Items) != 1 {
		t.Fatalf("%d organizations, want main alone", len(orgs.Items))
	}
	base, asset := "/orgs/"+orgs.Items[0].ID, "menu-"+suffix
	var a, acct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": asset, "address": e.targetHost, "platform": "linux", "description": "Rack 3",
		"protocols": []map[string]any{{"name": "ssh", "port": e.targetPort}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "menu " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": []string{confirmed.Session.User.ID}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, nil)

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(login string) (*ssh.Client, string, error) {
		var shown strings.Builder
		cl, err := ssh.Dial("tcp", e.gateway, &ssh.ClientConfig{
			User: login,
			Auth: []ssh.AuthMethod{ssh.PublicKeys(signer), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				out := make([]string, len(qs))
				for i, q := range qs {
					shown.WriteString(q)
					if !strings.HasPrefix(q, "Password") {
						out[i] = app.code(t)
					}
				}
				return out, nil
			})},
			// The gateway's own host key is not under test here.
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
			Timeout:         70 * time.Second,
		})
		return cl, shown.String(), err
	}

	direct := admin + "#" + e.targetUser + "@" + asset
	if _, shown, err := dial(direct); err == nil || !strings.HasPrefix(shown, "Password") {
		t.Fatalf("unknown key: %v, asked %q", err, shown)
	}
	var key created
	c.call(http.MethodPost, "/me/ssh-keys", map[string]string{"name": "e2e",
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}, http.StatusCreated, &key)

	cl, shown, err := dial(direct)
	if err != nil || strings.Contains(shown, "Password") {
		t.Fatalf("sign-in with the key: %v, asked %q", err, shown)
	}
	sess, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := sess.Output("id -un"); err != nil || strings.TrimSpace(string(out)) != e.targetUser {
		t.Fatalf("id -un: %q %v", out, err)
	}
	_ = cl.Close()

	// The menu: the only machine that matches, a command, and back.
	cl, _, err = dial(admin)
	if err != nil {
		t.Fatalf("menu: %v", err)
	}
	defer func() { _ = cl.Close() }()
	if sess, err = cl.NewSession(); err != nil {
		t.Fatal(err)
	}
	screen := &syncBuilder{}
	sess.Stdout = screen
	in, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 24, 100, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	send := func(keys, want string) {
		t.Helper()
		from := len(screen.String())
		if _, err := io.WriteString(in, keys); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(15 * time.Second); !strings.Contains(screen.String()[from:], want); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("after %q: no %q in %q", keys, want, screen.String()[from:])
			}
		}
	}
	send("", "")
	send(asset, "> "+asset)
	send("\x1b[C", "Rack 3")
	send("\x1b[D", "> "+asset)
	send("\r", "$ ")
	send("echo in-$((40+2))-menu\n", "in-42-menu")
	send("exit\n", "Session on "+e.targetUser+"@"+asset+" ended.")
	send("\x03", "")
	if err := sess.Wait(); err != nil {
		t.Fatalf("leaving the menu: %v", err)
	}

	// Removed, the key opens nothing more.
	c.call(http.MethodDelete, "/me/ssh-keys/"+key.ID, nil, http.StatusNoContent, nil)
	if _, shown, err := dial(admin); err == nil || !strings.HasPrefix(shown, "Password") {
		t.Fatalf("removed key: %v, asked %q", err, shown)
	}
}
