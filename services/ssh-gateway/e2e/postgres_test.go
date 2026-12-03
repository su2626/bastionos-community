// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestPostgreSQLThroughTheGateway connects a PostgreSQL client to a real
// server through the database gateway of the stack (ADR-0032): a token
// from the console is the password, the session is recorded with its
// statements, and a revoked token opens nothing.
func TestPostgreSQLThroughTheGateway(t *testing.T) {
	e := loadEnv(t)
	gateway, target, pgPassword := os.Getenv("BASTION_E2E_PG"), os.Getenv("BASTION_E2E_PG_TARGET"), os.Getenv("E2E_PG_PASSWORD")
	if gateway == "" || target == "" || pgPassword == "" {
		t.Skip("end-to-end test: run scripts/ssh-e2e.sh against a running stack")
	}
	targetHost, p, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	targetPort, _ := strconv.Atoi(p)
	gwHost, gwPort, err := net.SplitHostPort(gateway)
	if err != nil {
		t.Fatal(err)
	}

	suffix := random(t, 4)
	admin, password, orgSlug := "pg-"+suffix, "Pg-"+random(t, 16), "pg-"+suffix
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
	orgSlug = e.organization(c, orgSlug, "PG "+suffix)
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

	// The database, its account and password, and a policy for the user.
	asset := "pg-" + suffix
	var a, acct created
	c.call(http.MethodPost, base+"/assets", map[string]any{"name": asset, "address": targetHost, "platform": "postgresql",
		"protocols": []map[string]any{{"name": "postgresql", "port": targetPort}}}, http.StatusCreated, &a)
	c.call(http.MethodPost, base+"/assets/"+a.ID+"/accounts", map[string]string{"username": "app", "credential_type": "password"},
		http.StatusCreated, &acct)
	c.call(http.MethodPut, base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": pgPassword}, http.StatusNoContent, nil)
	c.call(http.MethodPost, base+"/access-policies", map[string]any{"name": "db " + suffix, "effect": "allow", "protocols": []string{"postgresql"},
		"subjects": map[string]any{"users": []string{verified.User.ID}}, "targets": map[string]any{"assets": []string{a.ID}}},
		http.StatusCreated, nil)

	// A command policy refuses DROP TABLE on PostgreSQL (ADR-0034).
	c.call(http.MethodPost, base+"/command-policies", map[string]any{"name": "e2e no drop " + suffix, "priority": 10, "action": "deny",
		"match": "regex", "patterns": []string{`^drop\s+table\b`}, "protocols": []string{"postgresql"}}, http.StatusCreated, nil)

	// A token from the console, given as the client's password.
	var tk struct {
		ID       string `json:"id"`
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}
	c.call(http.MethodPost, base+"/database-tokens", map[string]any{"account": "app", "asset": asset, "ttl_minutes": 60}, http.StatusCreated, &tk)
	if tk.UserName != admin+"#app@"+asset {
		t.Fatalf("user name %q", tk.UserName)
	}
	dsn := func(token, sslmode string) string {
		return fmt.Sprintf("host=%s port=%s dbname=app user='%s' password='%s' sslmode=%s connect_timeout=20", gwHost, gwPort, tk.UserName, token, sslmode)
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn(tk.Token, "require"))
	if err != nil {
		t.Fatal(err)
	}
	var who string
	if err := conn.QueryRow(ctx, "SELECT current_user").Scan(&who); err != nil || who != "app" {
		t.Fatalf("current_user %q %v", who, err)
	}
	if _, err := conn.Exec(ctx, "CREATE TABLE IF NOT EXISTS orders (id int)"); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, "DROP TABLE orders")
	var refusal *pgconn.PgError
	if !errors.As(err, &refusal) || refusal.Code != "42501" || !strings.Contains(refusal.Message, `policy "e2e no drop `+suffix+`"`) {
		t.Fatalf("drop table: %v", err)
	}
	var n int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM orders WHERE id > $1", 0).Scan(&n); err != nil {
		t.Fatalf("the table is gone: %v", err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// Without TLS, or with a wrong token: refused with a clear message.
	for _, d := range []string{dsn(tk.Token, "disable"), dsn("bdt_wrong", "require")} {
		_, err := pgx.Connect(ctx, d)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || !strings.HasPrefix(pe.Code, "28") {
			t.Fatalf("refusal: %v", err)
		}
	}

	// The connection and its statements, as an administrator sees them.
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			Protocol string `json:"protocol"`
			Status   string `json:"status"`
		} `json:"items"`
	}
	deadline := time.Now().Add(20 * time.Second)
	var id string
	for id == "" && time.Now().Before(deadline) {
		c.call(http.MethodGet, base+"/connections?limit=10", nil, http.StatusOK, &list)
		for _, it := range list.Items {
			if it.Protocol == "postgresql" && it.Status != "active" && it.Status != "authorized" {
				id = it.ID
			}
		}
		if id == "" {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if id == "" {
		t.Fatalf("no ended postgresql connection: %+v", list.Items)
	}
	commands := c.raw(http.MethodGet, base+"/connections/"+id+"/commands", http.StatusOK)
	for _, want := range []string{"SELECT current_user", "CREATE TABLE IF NOT EXISTS orders (id int)", `"source":"sql"`,
		`"name":"e2e no drop ` + suffix + `"`, `"action":"deny"`} {
		if !strings.Contains(commands, want) {
			t.Errorf("statement %q not recorded: %s", want, commands)
		}
	}

	// Revoked, the token opens nothing.
	c.call(http.MethodDelete, base+"/database-tokens/"+tk.ID, nil, http.StatusNoContent, nil)
	_, err = pgx.Connect(ctx, dsn(tk.Token, "require"))
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "28P01" {
		t.Fatalf("revoked token: %v", err)
	}
}
