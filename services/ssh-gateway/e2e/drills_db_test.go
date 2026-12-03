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

// Failure drills of the database gateway (ADR-0049), on the stack of
// scripts/ha-drills.sh: two database gateway replicas in front of a real
// PostgreSQL server (pg-target).

// notRecorded is what the gateway answers for a statement it could not
// record (dbcore.NotRecorded).
const notRecorded = "BastionOS could not record it"

// database gives the drill's user a PostgreSQL asset and a token, and
// returns how to connect through the gateway at addr.
func (d *drill) database() func(addr string) string {
	d.t.Helper()
	gw1, target, pw := os.Getenv("BASTION_E2E_PG"), os.Getenv("BASTION_E2E_PG_TARGET"), os.Getenv("E2E_PG_PASSWORD")
	if gw1 == "" || target == "" || pw == "" {
		d.t.Skip("database drills: run scripts/ha-drills.sh or scripts/audit-drills.sh")
	}
	host, p, err := net.SplitHostPort(target)
	if err != nil {
		d.t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	asset := "pg-drill-" + random(d.t, 4)
	var a, acct created
	d.c.call(http.MethodPost, d.base+"/assets", map[string]any{"name": asset, "address": host, "platform": "postgresql",
		"protocols": []map[string]any{{"name": "postgresql", "port": port}}}, http.StatusCreated, &a)
	d.c.call(http.MethodPost, d.base+"/assets/"+a.ID+"/accounts", map[string]string{"username": "app", "credential_type": "password"},
		http.StatusCreated, &acct)
	d.c.call(http.MethodPut, d.base+"/accounts/"+acct.ID+"/secret", map[string]string{"password": pw}, http.StatusNoContent, nil)
	d.c.call(http.MethodPost, d.base+"/access-policies", map[string]any{"name": "db " + asset, "effect": "allow",
		"protocols": []string{"postgresql"}, "subjects": map[string]any{"users": []string{d.userID}},
		"targets": map[string]any{"assets": []string{a.ID}}}, http.StatusCreated, nil)
	var tk struct {
		Token    string `json:"token"`
		UserName string `json:"user_name"`
	}
	d.c.call(http.MethodPost, d.base+"/database-tokens", map[string]any{"account": "app", "asset": asset, "ttl_minutes": 60},
		http.StatusCreated, &tk)
	return func(addr string) string {
		h, p, _ := net.SplitHostPort(addr)
		return fmt.Sprintf("host=%s port=%s dbname=app user='%s' password='%s' sslmode=require connect_timeout=20", h, p, tk.UserName, tk.Token)
	}
}

func (d *drill) pgConnect(dsn string) *pgx.Conn {
	d.t.Helper()
	c, err := pgx.Connect(d.t.Context(), dsn)
	if err != nil {
		d.t.Fatalf("database sign-in: %v", err)
	}
	d.t.Cleanup(func() { _ = c.Close(d.t.Context()) })
	return c
}

// timedQuery runs SELECT 1 and reports how long it took.
func timedQuery(t *testing.T, c *pgx.Conn) (time.Duration, error) {
	start := time.Now()
	var n int
	err := c.QueryRow(t.Context(), "SELECT 1").Scan(&n)
	return time.Since(start), err
}

// One database gateway is killed: its sessions drop, the other replica's
// go on and take new sign-ins with the same token; the lost connection is
// ended by the control plane (gateway_lost).
func (d *drill) dbGatewayLost(t *testing.T) {
	d.t, d.c.t = t, t
	dsn := d.database()
	gw1, gw2 := os.Getenv("BASTION_E2E_PG"), os.Getenv("BASTION_E2E_PG2")
	lost, kept := d.pgConnect(dsn(gw1)), d.pgConnect(dsn(gw2))
	if _, err := timedQuery(t, lost); err != nil {
		t.Fatal(err)
	}
	before := map[string]bool{}
	for _, c := range d.connections() {
		if c.Status == "active" {
			before[c.ID] = true
		}
	}
	d.run("kill db-gateway")
	t.Cleanup(func() { d.run("start db-gateway") })
	killed := time.Now()
	if _, err := timedQuery(t, lost); err == nil {
		t.Fatal("a session on the killed database gateway still answers")
	} else {
		d.measured("session on the killed database gateway: failed for the client %s after the kill", time.Since(killed).Round(time.Millisecond))
	}
	if took, err := timedQuery(t, kept); err != nil {
		t.Fatalf("the other database gateway's session: %v", err)
	} else {
		d.measured("session on the other database gateway: answered in %s", took.Round(time.Millisecond))
	}
	start := time.Now()
	fresh := d.pgConnect(dsn(gw2))
	d.measured("new database sign-in on the other replica, same token: succeeded in %s", time.Since(start).Round(time.Millisecond))
	_ = fresh.Close(t.Context())

	deadline := time.Now().Add(6 * time.Minute)
	for {
		ended := ""
		for _, c := range d.connections() {
			if before[c.ID] && c.Status == "failed" && c.Reason == "gateway_lost" {
				ended = c.ID
			}
		}
		if ended != "" {
			d.measured("lost database connection ended by the control plane (gateway_lost) %s after the kill", time.Since(killed).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the lost database connection was not ended")
		}
		time.Sleep(5 * time.Second)
	}
	d.run("start db-gateway")
}

// PostgreSQL (BastionOS's own database) is stopped while a database
// session is open: a statement that cannot be recorded is refused and
// never reaches the server; the session stays open and works again once
// the database is back (ADR-0049).
func (d *drill) postgresLostDatabaseSession(t *testing.T) {
	d.t, d.c.t = t, t
	dsn := d.database()
	c := d.pgConnect(dsn(os.Getenv("BASTION_E2E_PG2")))
	ctx := t.Context()
	if _, err := c.Exec(ctx, "CREATE TABLE IF NOT EXISTS drill_unrecorded (x int)"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "TRUNCATE drill_unrecorded"); err != nil {
		t.Fatal(err)
	}
	d.run("stop postgres")
	t.Cleanup(func() { d.run("start postgres") })
	stopped := time.Now()
	start := time.Now()
	_, err := c.Exec(ctx, "INSERT INTO drill_unrecorded VALUES (1)")
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || !strings.Contains(pe.Message, notRecorded) {
		t.Fatalf("statement while BastionOS's database is down: %v", err)
	}
	d.measured("statement while PostgreSQL is down: refused in %s, not sent to the server (%s)", time.Since(start).Round(time.Millisecond), pe.Message)
	time.Sleep(20 * time.Second) // heartbeats fail meanwhile
	d.run("start postgres")
	if took, ok := d.ready(d.e.api+"/readyz", 3*time.Minute); !ok {
		t.Fatal("the control plane did not become ready again")
	} else {
		d.measured("control plane ready %s after PostgreSQL's start (down for %s)", took.Round(time.Millisecond), time.Since(stopped).Round(time.Second))
	}
	var n int
	if err := c.QueryRow(ctx, "SELECT count(*) FROM drill_unrecorded").Scan(&n); err != nil {
		t.Fatalf("the session did not survive the outage: %v", err)
	}
	if n != 0 {
		t.Fatalf("the refused statement ran: %d rows", n)
	}
	d.measured("same session after the outage: answers; the refused statement never ran (0 rows)")
}
