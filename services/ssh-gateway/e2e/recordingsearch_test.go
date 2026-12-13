// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// TestRecordingSearchLab is the lab of search in recordings (ADR-0122):
// on the Compose stack it opens an SSH shell where a person types and
// corrects `rm -rf`, shows a table and a progress bar, then a PostgreSQL
// session on a table of the same name, and checks that a search finds
// each session with the moment of its replay. The sessions stay in the
// stack: with BASTION_LAB_USER set, that user (an administrator of the
// organization, who enrols an app at first sign-in) is given the printed
// password, to try the search in the console. Run by
// scripts/lab-recording-search.sh (and scripts/ssh-e2e.sh).
func TestRecordingSearchLab(t *testing.T) {
	e := loadEnv(t)
	pgGateway, pgTarget, pgPassword := os.Getenv("BASTION_E2E_PG"), os.Getenv("BASTION_E2E_PG_TARGET"), os.Getenv("E2E_PG_PASSWORD")
	if pgGateway == "" || pgTarget == "" || pgPassword == "" {
		t.Skip("end-to-end test: run scripts/ssh-e2e.sh against a running stack")
	}
	suffix := random(t, 4)
	admin, password := "lab-"+suffix, "Lab-"+random(t, 16)

	// An administrator with an app, in the organization of the run.
	e.setPassword(t, admin, "system", password)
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
	e.importLicense(c)
	orgSlug := e.organization(c, "lab-"+suffix, "Lab "+suffix)
	e.setPassword(t, admin, orgSlug, password)
	c.login(admin, password)
	var verified sessionInfo
	c.call(http.MethodPost, "/auth/mfa/verify", map[string]string{"code": app.code(t)}, http.StatusOK, &verified)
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
	base := "/orgs/" + org

	// An SSH server and a PostgreSQL database, with an account each.
	sshAsset, pgAsset := "lab-web-"+suffix, "lab-pg-"+suffix
	var sa, sacct, pa, pacct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": sshAsset, "address": e.targetHost, "platform": "linux",
		"protocols": []map[string]any{{"name": "ssh", "port": e.targetPort}}}, http.StatusCreated, &sa)
	c.call(http.MethodPost, base+"/assets/"+sa.ID+"/accounts", map[string]string{"username": e.targetUser, "credential_type": "password"},
		http.StatusCreated, &sacct)
	c.call(http.MethodPut, base+"/accounts/"+sacct.ID+"/secret", map[string]string{"password": e.targetPassword}, http.StatusNoContent, nil)
	pgHost, pgPortText, err := net.SplitHostPort(pgTarget)
	if err != nil {
		t.Fatal(err)
	}
	pgPort, _ := strconv.Atoi(pgPortText)
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": pgAsset, "address": pgHost, "platform": "postgresql",
		"protocols": []map[string]any{{"name": "postgresql", "port": pgPort}}}, http.StatusCreated, &pa)
	c.call(http.MethodPost, base+"/assets/"+pa.ID+"/accounts", map[string]string{"username": "app", "credential_type": "password"},
		http.StatusCreated, &pacct)
	c.call(http.MethodPut, base+"/accounts/"+pacct.ID+"/secret", map[string]string{"password": pgPassword}, http.StatusNoContent, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "lab " + suffix, "effect": "allow",
		"protocols": []string{"ssh", "postgresql"}, "subjects": map[string]any{"users": []string{verified.User.ID}},
		"targets": map[string]any{"assets": []string{sa.ID, pa.ID}}}, http.StatusCreated, nil)

	table := "invoices_" + suffix
	// 1. A shell, typed key by key.
	cl, err := ssh.Dial("tcp", e.gateway, &ssh.ClientConfig{
		User: admin + "#" + e.targetUser + "@" + sshAsset,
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
		Timeout:         20 * time.Second,
	})
	if err != nil {
		t.Fatalf("sign-in through the gateway: %v", err)
	}
	labShell(t, cl, []string{
		// "rm -rx", corrected with backspace before Enter.
		"mkdir -p /tmp/lab-cache && rm -rx\bf /tmp/lab-cache",
		"printf ' id | total\\n----+------\\n " + table + " | 42\\n'",
		"for i in 10 50 100; do printf '\\rcopy %s%%' $i; sleep 0.3; done; echo",
		"export PGPASSWORD=lab-secret-" + suffix,
		"exit",
	})
	_ = cl.Close()

	// 2. A database session on a table of the same name.
	gwHost, gwPort, err := net.SplitHostPort(pgGateway)
	if err != nil {
		t.Fatal(err)
	}
	var tk struct {
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}
	c.call(http.MethodPost, base+"/database-tokens", map[string]any{"account": "app", "asset": pgAsset, "ttl_minutes": 60}, http.StatusCreated, &tk)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, fmt.Sprintf("host=%s port=%s dbname=app user='%s' password='%s' sslmode=require connect_timeout=20",
		gwHost, gwPort, tk.UserName, tk.Token))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"CREATE TABLE IF NOT EXISTS " + table + " (id int, total int)", "INSERT INTO " + table + " VALUES (1, 42)",
		"SELECT sum(total) FROM " + table} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = conn.Close(ctx)

	// The searches.
	type hit struct {
		Kind     string `json:"kind"`
		OffsetMS *int64 `json:"offset_ms"`
		Text     string `json:"text"`
	}
	type page struct {
		Items []struct {
			AssetName string `json:"asset_name"`
			Protocol  string `json:"protocol"`
			Items     []hit  `json:"items"`
		} `json:"items"`
		Pending int `json:"pending"`
	}
	search := func(q string, sessions int) page {
		t.Helper()
		var p page
		deadline := time.Now().Add(60 * time.Second)
		for {
			c.call(http.MethodGet, base+"/recording-search?q="+url.QueryEscape(q), nil, http.StatusOK, &p)
			if len(p.Items) >= sessions && p.Pending == 0 {
				return p
			}
			if time.Now().After(deadline) {
				t.Fatalf("search %q: %+v", q, p)
			}
			time.Sleep(time.Second)
		}
	}
	p := search("rm -rf /tmp/lab-cache", 1)
	var shown *hit
	for i, h := range p.Items[0].Items {
		if h.Kind == "output" {
			shown = &p.Items[0].Items[i]
		}
	}
	if p.Items[0].AssetName != sshAsset || shown == nil || shown.OffsetMS == nil || !strings.HasSuffix(shown.Text, "rm -rf /tmp/lab-cache") {
		t.Fatalf("rm -rf: %+v", p)
	}
	// The table: shown in the shell, run in the database session.
	p = search(table, 2)
	protocols := map[string]bool{}
	for _, s := range p.Items {
		protocols[s.Protocol] = true
	}
	if len(p.Items) != 2 || !protocols["ssh"] || !protocols["postgresql"] {
		t.Fatalf("%s: %+v", table, p)
	}
	// The progress bar ends at 100 %; the secret is redacted.
	// (Earlier runs of the lab in the stack are found too: newest first.)
	if p := search("copy 100%", 1); p.Items[0].AssetName != sshAsset {
		t.Fatalf("progress bar: %+v", p)
	}
	c.call(http.MethodGet, base+"/recording-search?q="+url.QueryEscape("lab-secret-"+suffix), nil, http.StatusOK, &p)
	if len(p.Items) != 0 {
		t.Fatalf("the secret is searchable: %+v", p)
	}

	// The lab: a user to try it in the console.
	if user := os.Getenv("BASTION_LAB_USER"); user != "" {
		labPassword := "Lab-" + random(t, 12)
		e.setPassword(t, user, orgSlug, labPassword)
		web := e.web
		if web == "" {
			web = e.api
		}
		fmt.Printf("\nLab ready. Sign in at %s/admin/recording-search as %s, password %s\n"+
			"(the console asks for an authenticator app at the first sign-in), then search for:\n"+
			"  rm -rf          the command typed and corrected in the shell of %s\n"+
			"  %s   the table, in the shell and in the database session of %s\n"+
			"  copy 100%%       the last state of a progress bar\n"+
			"  lab-secret      nothing: secrets are redacted\n\n", web, user, labPassword, sshAsset, table, pgAsset)
	}
}

// labShell opens a shell on cl and types each line key by key, waiting
// for the prompt between them, as a person does.
func labShell(t *testing.T, cl *ssh.Client, lines []string) {
	t.Helper()
	sh, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sh.Close() }()
	if err := sh.RequestPty("xterm", 24, 100, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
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
	prompts := func() int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(shown.String(), "$ ")
	}
	waitPrompt := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); prompts() < n; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				mu.Lock()
				defer mu.Unlock()
				t.Fatalf("terminal: no prompt in %q", shown.String())
			}
		}
	}
	waitPrompt(1)
	for i, line := range lines {
		for _, k := range line + "\r" {
			if _, err := in.Write([]byte(string(k))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(15 * time.Millisecond)
		}
		if line != "exit" {
			waitPrompt(i + 2)
		}
	}
	_ = sh.Wait()
}
