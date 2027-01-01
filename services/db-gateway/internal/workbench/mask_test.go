// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/pg"
)

var maskRules = []datamask.Rule{
	{ID: "m1", Name: "Cards", Version: 1, Priority: 10, Columns: []string{"card_number"}, Method: datamask.MethodPartial, KeepEnd: 4},
	{ID: "m2", Name: "E-mails", Version: 1, Priority: 20, Columns: []string{"email"}, Method: datamask.MethodEmail},
}

func TestCollectorMasks(t *testing.T) {
	set, err := datamask.Compile(maskRules)
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{lim: Limits{Rows: 10, Cell: 6, Bytes: 1 << 20, Results: 10}, mask: &masker{set: set}, query: "SELECT * FROM t"}
	r := c.begin([]string{"id", "card_number", "email"})
	s := func(v string) *string { return &v }
	c.add(r, []*string{s("1"), s("4111111111111111"), nil})
	// Masked before it is cut: the cut never shows what the mask hides.
	if got := *c.results[0].Rows[0][1]; got != "******…" {
		t.Fatalf("masked then clipped: %q", got)
	}
	if c.results[0].Rows[0][2] != nil || !slices.Equal(c.results[0].Masked, []int{1, 2}) {
		t.Fatalf("result: %+v", c.results[0])
	}
	// A whole row would carry the card number under no column's name.
	wm := &masker{set: set, kind: kinds[PostgreSQL]}
	for _, q := range []string{"SELECT row_to_json(c) FROM customers c", "SELECT c FROM customers c", "SELECT customers FROM customers",
		"SELECT * FROM customers AS s(a, b, c, d)", "WITH s(a, b, c, d) AS (SELECT * FROM customers) SELECT * FROM s"} {
		if r := wm.refused(q); r == nil || !strings.Contains(refusalMessage(r), "whole row") ||
			!strings.Contains(refusalMessage(r), "name the columns instead of renaming them by position") {
			t.Fatalf("%s: not refused", q)
		}
	}
	if wm.refused("SELECT c.id, c.card_number FROM customers c") != nil {
		t.Fatal("named columns refused")
	}
	var none *masker
	if none.plan("SELECT card_number AS x", []string{"x"}) != nil || none.refused("EXEC('x')") != nil {
		t.Fatal("no masker masks nothing")
	}
}

// TestWorkbenchMasksPostgreSQL runs a masked session through the gateway's
// PostgreSQL server to a real server (ADR-0108): results and exports are
// masked, statements that could pass the values on are refused, and a
// database client given such a grant is refused.
func TestWorkbenchMasksPostgreSQL(t *testing.T) {
	admin := os.Getenv("BASTION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("BASTION_TEST_DATABASE_URL not set")
	}
	ctx := t.Context()
	ac, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ac.Close(context.Background()) }()
	suffix := time.Now().UnixNano()
	role, schema := fmt.Sprintf("wbm_%d", suffix), fmt.Sprintf("mask_%d", suffix)
	const password = "workbench pass"
	if _, err := ac.Exec(ctx, fmt.Sprintf(`SET password_encryption = 'scram-sha-256';
CREATE ROLE %[1]s LOGIN PASSWORD '%[2]s';
CREATE SCHEMA %[3]s;
CREATE TABLE %[3]s.customers (id int PRIMARY KEY, name text, email text, card_number text);
INSERT INTO %[3]s.customers VALUES (1, 'Jeanne', 'jeanne@example.com', '4111111111111111'), (2, 'Paul', NULL, '5500000000000004');
GRANT USAGE ON SCHEMA %[3]s TO %[1]s;
GRANT SELECT ON ALL TABLES IN SCHEMA %[3]s TO %[1]s;`, role, password, schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ac.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE; DROP ROLE IF EXISTS "+role)
	})
	u, _ := url.Parse(admin)
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	grant := dbcore.Grant{OrgID: "org", AssetName: "pg", Address: host, Port: p, Username: role, CredentialType: "password",
		Actions: []string{"connect", "export"}, ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops, MaskingPolicies: maskRules}
	cp := &fakeCP{grant: grant}
	srv := &pg.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: time.Second}
	h := newHarness(t, PostgreSQL, "bob#app@pg", strings.TrimPrefix(u.Path, "/"), cp, srv.Serve)
	h.wb.Limits = Limits{Rows: 100, Cell: 4096, Bytes: 1 << 20, Results: 10}
	b, m := h.open("ticket", h.user, PostgreSQL)
	if m.Type != "ready" {
		t.Fatalf("open: %+v", m)
	}
	rows := func(m message) string {
		t.Helper()
		if m.Type != "result" {
			t.Fatalf("not a result: %+v", m)
		}
		var lines []string
		for _, r := range m.Results[len(m.Results)-1].Rows {
			var cells []string
			for _, v := range r {
				if v == nil {
					cells = append(cells, "NULL")
				} else {
					cells = append(cells, *v)
				}
			}
			lines = append(lines, strings.Join(cells, "|"))
		}
		return strings.Join(lines, "\n")
	}
	tbl := schema + ".customers"
	m = b.query(1, "SELECT * FROM "+tbl+" ORDER BY id")
	if got := rows(m); got != "1|Jeanne|j***@example.com|************1111\n2|Paul|NULL|************0004" || !slices.Equal(m.Results[0].Masked, []int{2, 3}) {
		t.Fatalf("select *: %q %v", got, m.Results[0].Masked)
	}
	// A filter on a masked column shows the rest as it is.
	if got := rows(b.query(2, "SELECT id, name FROM "+tbl+" WHERE email = 'jeanne@example.com'")); got != "1|Jeanne" {
		t.Fatalf("filter: %q", got)
	}
	// Renamed or computed: masked too.
	for i, q := range []string{
		"SELECT id, card_number AS c FROM " + tbl + " ORDER BY id",
		"SELECT id, substr(card_number, 1, 20) FROM " + tbl + " ORDER BY id",
		"WITH x AS (SELECT id, email AS e FROM " + tbl + ") SELECT * FROM x ORDER BY id",
		"SELECT *, card_number AS x FROM " + tbl + " ORDER BY id",
	} {
		if got := rows(b.query(int64(10+i), q)); strings.Contains(got, "4111") && !strings.Contains(got, "*") || strings.Contains(got, "jeanne@") {
			t.Fatalf("%s: %q", q, got)
		}
	}
	// What could pass the values on is refused before it runs.
	for i, q := range []string{
		"CREATE TEMP TABLE leak AS SELECT card_number FROM " + tbl,
		"PREPARE s AS SELECT 1",
		"SELECT query_to_xml('select card_number as x from " + tbl + "', true, false, '')",
		"DO $$ BEGIN PERFORM 1; END $$",
		`SELECT "query_to_xml"('select card_number from ` + tbl + `', true, false, '')`,
		"SELECT row_to_json(c) FROM " + tbl + " c",
		"SELECT to_json(c), json_agg(c) FROM " + tbl + " c GROUP BY c",
		"SELECT c FROM " + tbl + " c",
		"SELECT x FROM (SELECT c::text AS x FROM " + tbl + " c) s",
		"SELECT * FROM " + tbl + " AS s(a, b, c, d)",
		"WITH s(a, b, c, d) AS (SELECT * FROM " + tbl + ") SELECT * FROM s",
	} {
		if m := b.query(int64(20+i), q); m.Type != "error" || m.Code != "MASKED" || !strings.Contains(m.Message, "masking policy") {
			t.Fatalf("%s: %+v", q, m)
		}
	}
	// Each is recorded once, by the workbench, as denied by its masking
	// policy: the server never saw it.
	h.cp.mu.Lock()
	var leaks []dbcore.CommandItem
	for _, it := range h.cp.items {
		if strings.Contains(it.Command, "leak") {
			leaks = append(leaks, it)
		}
	}
	h.cp.mu.Unlock()
	if len(leaks) != 1 || leaks[0].Policy == nil || leaks[0].Policy.ID != "m1" || leaks[0].Policy.Action != "deny" {
		t.Fatalf("refused statement records: %+v", leaks)
	}
	// Exports are masked: a table as CSV, as SQL, and a query's rows.
	objects := []exportObject{{Schema: schema, Table: "customers"}}
	file, got := b.exportOf(h, 30, message{Format: FormatCSV, Objects: objects})
	records, err := csv.NewReader(bytes.NewReader(file)).ReadAll()
	if err != nil || got.Type != "exported" || len(records) != 3 || records[1][3] != "************1111" || records[1][2] != "j***@example.com" {
		t.Fatalf("csv: %+v %q %v", got, file, err)
	}
	file, got = b.exportOf(h, 31, message{Format: FormatSQL, Objects: objects})
	if got.Type != "exported" || strings.Contains(string(file), "4111111111111111") || !strings.Contains(string(file), "'************1111'") {
		t.Fatalf("sql: %+v %s", got, file)
	}
	file, got = b.exportOf(h, 32, message{Format: FormatCSV, SQL: "SELECT card_number AS c FROM " + tbl})
	if got.Type != "exported" || strings.Contains(string(file), "4111111111111111") {
		t.Fatalf("query export: %+v %q", got, file)
	}
	b.send(message{Type: "export", ID: 33, Format: FormatCSV, SQL: "SELECT * FROM query_to_xml('x', true, false, '')"})
	if m := b.read(); m.Type != "error" || m.Code != "MASKED" {
		t.Fatalf("refused query export: %+v", m)
	}

	// A database client given such a grant is refused, and the
	// connection ends.
	cp2 := &fakeCP{grant: grant, user: "bob#app@pg", ended: map[string]string{}}
	native := &pg.Server{CP: cp2, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- native.Serve(sctx, ln) }()
	defer func() {
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()
	cfg, err := pgconn.ParseConfig(fmt.Sprintf("host=127.0.0.1 port=%d user=bob#app@pg password=ticket dbname=x sslmode=require",
		ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- the test's own server
	if c, err := pgconn.ConnectConfig(ctx, cfg); err == nil {
		_ = c.Close(ctx)
		t.Fatal("a database client opened a masked connection")
	}
	// The client is told of the refusal before the end is recorded.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		ended, _ := cp2.snapshot()
		if ended["conn-1"] == dbcore.ReasonMaskedWorkbenchOnly {
			break
		}
		if ended["conn-1"] != "" || time.Now().After(deadline) {
			t.Fatalf("ended: %v", ended)
		}
	}
}
