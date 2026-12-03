// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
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

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/mysql"
	"github.com/su2626/bastionos/services/db-gateway/internal/pg"
)

func TestExportNames(t *testing.T) {
	m := message{Format: FormatCSV, Database: "app", Objects: []exportObject{{Schema: "shop", Table: "orders"}, {Schema: "shop", Table: "lines"}}}
	if !validExport(m) || fileName(m) != "app-shop.zip" || exportPath(m) != "app: shop (2 tables) [csv]" {
		t.Fatalf("%v %q %q", validExport(m), fileName(m), exportPath(m))
	}
	m.Format = FormatSQL
	m.Objects = m.Objects[:1]
	if fileName(m) != "app-shop.orders.sql" || exportPath(m) != "app: shop.orders [sql]" {
		t.Fatalf("%q %q", fileName(m), exportPath(m))
	}
	for _, bad := range []message{
		{Format: "xml", Objects: m.Objects},
		{Format: FormatSQL},
		{Format: FormatSQL, Objects: []exportObject{{Schema: "s"}}},
		{Format: FormatSQL, Objects: []exportObject{{Table: "a\x00"}}},
		{Format: FormatSQL, Objects: []exportObject{{Table: "a"}, {Table: "a"}}},
		{Format: FormatSQL, Objects: []exportObject{{Table: strings.Repeat("a", 129)}}},
	} {
		if validExport(bad) {
			t.Fatalf("accepted %+v", bad)
		}
	}
	q := message{Format: FormatCSV, Database: "app", SQL: "SELECT *\n  FROM t;;  "}
	if !validExport(q) || fileName(q) != "app-query.csv" || exportPath(q) != "app: query: SELECT * FROM t [csv]" || exportQuery(q.SQL) != "SELECT *\n  FROM t" {
		t.Fatalf("%v %q %q", validExport(q), fileName(q), exportPath(q))
	}
	if long := exportPath(message{Format: FormatCSV, SQL: strings.Repeat("é", 300)}); !strings.HasSuffix(long, "… [csv]") || len([]rune(long)) != len("query: ")+queryShown+len("… [csv]")-2 {
		t.Fatal(long)
	}
	// The record of a query's export keeps no credential.
	for proto, sql := range map[string]string{
		PostgreSQL: "SELECT dblink_connect('host=db user=u password=s3cret dbname=x')",
		MySQL:      "SELECT * FROM t WHERE x = PASSWORD('s3cret')",
		SQLServer:  "ALTER LOGIN u WITH PASSWORD = N's3cret'; SELECT 1",
	} {
		if p := exportPath(redactQuery(message{Format: FormatCSV, SQL: sql}, proto)); strings.Contains(p, "s3cret") || !strings.Contains(p, "***") {
			t.Fatalf("%s: %q", proto, p)
		}
	}
	for _, bad := range []message{
		{Format: FormatSQL, SQL: "SELECT 1"},
		{Format: FormatCSV, SQL: " ; "},
		{Format: FormatCSV, SQL: "SELECT 1", Objects: []exportObject{{Table: "a"}}},
		{Format: FormatCSV, SQL: "SELECT '\x00'"},
	} {
		if validExport(bad) {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if safeFile(`../../etc/"x"`) != "etc__x" {
		t.Fatal(safeFile(`../../etc/"x"`))
	}
}

func TestDialectQuoting(t *testing.T) {
	cases := []struct {
		d               dialect
		ident, lit, bin string
	}{
		{pgDialect{}, `"a""b"`, `E'it''s \\ ok'`, `E'\\x00ff'`},
		{mysqlDialect{}, "`a\"b`", `'it''s \\ ok'`, "X'00ff'"},
		{mssqlDialect{}, `[a"b]`, `N'it''s \ ok'`, "0x00FF"},
	}
	for _, c := range cases {
		if got := c.d.ident(`a"b`); got != c.ident {
			t.Errorf("%T ident %s", c.d, got)
		}
		if got := c.d.literal(`it's \ ok`); got != c.lit {
			t.Errorf("%T literal %s", c.d, got)
		}
		if got := c.d.binary([]byte{0, 0xff}); got != c.bin {
			t.Errorf("%T binary %s", c.d, got)
		}
	}
	if got := (mssqlDialect{}).ident("a]b"); got != "[a]]b]" {
		t.Error(got)
	}
	if got := (mysqlDialect{}).literal("a\x00\n\x1a"); got != `'a\0\n\Z'` {
		t.Error(got)
	}
	// A quote is doubled, never escaped by a backslash: with
	// NO_BACKSLASH_ESCAPES, \' would end the literal.
	if got := (mysqlDialect{}).literal(`x\' OR 1=1 -- `); got != `'x\\'' OR 1=1 -- '` {
		t.Error(got)
	}
}

// exportOf runs an export and returns the file, checking its end and its
// record.
func (b *browser) exportOf(h *harness, id int64, m message) ([]byte, message) {
	b.t.Helper()
	m.Type, m.ID = "export", id
	b.send(m)
	var file []byte
	for {
		got := b.read()
		if got.ID != id {
			b.t.Fatalf("answer to %d: %+v", id, got)
		}
		switch got.Type {
		case "export_data":
			chunk, err := base64.StdEncoding.DecodeString(got.Data)
			if err != nil {
				b.t.Fatal(err)
			}
			file = append(file, chunk...)
			continue
		case "exported":
			sum := sha256.Sum256(file)
			if got.Bytes != int64(len(file)) || got.SHA256 != hex.EncodeToString(sum[:]) {
				b.t.Fatalf("exported %d bytes %s, got %d", got.Bytes, got.SHA256, len(file))
			}
		}
		h.cp.mu.Lock()
		last := h.cp.transfers[len(h.cp.transfers)-1]
		h.cp.mu.Unlock()
		if last.Operation != "export" || last.Bytes != int64(len(file)) && got.Type == "exported" ||
			got.Type == "exported" && (last.SHA256 != got.SHA256 || last.Outcome != "ok") {
			b.t.Fatalf("recorded %+v for %+v", last, got)
		}
		return file, got
	}
}

// roundTrip exports objects as SQL and CSV, restores the SQL file after
// drop, and compares the rows dump gives before and after.
func roundTrip(t *testing.T, h *harness, database string, objects []exportObject, dump func() []string, drop func(), restore func(string)) {
	t.Helper()
	h.cp.mu.Lock()
	h.cp.used, h.cp.grant.Actions = false, []string{"connect"}
	h.cp.mu.Unlock()
	b, m := h.open("ticket", h.user, h.prot)
	if m.Type != "ready" {
		t.Fatalf("open: %+v", m)
	}
	// connect alone does not export; the refusal is recorded.
	if _, got := b.exportOf(h, 1, message{Format: FormatSQL, Database: database, Objects: objects}); got.Code != "EXPORT_DENIED" {
		t.Fatalf("without export: %+v", got)
	}
	h.cp.mu.Lock()
	if last := h.cp.transfers[len(h.cp.transfers)-1]; last.Outcome != "denied" {
		t.Fatalf("refusal recorded as %+v", last)
	}
	h.cp.used, h.cp.grant.Actions = false, []string{"connect", "export"}
	h.cp.mu.Unlock()
	b, m = h.open("ticket", h.user, h.prot)
	if m.Type != "ready" {
		t.Fatalf("open: %+v", m)
	}
	before := dump()
	file, got := b.exportOf(h, 2, message{Format: FormatSQL, Database: database, Objects: objects})
	if got.Type != "exported" || !strings.HasSuffix(got.Name, ".sql") {
		t.Fatalf("sql: %+v", got)
	}
	// One table as CSV: a header, then its rows.
	one, got := b.exportOf(h, 3, message{Format: FormatCSV, Database: database, Objects: objects[:1]})
	if got.Type != "exported" || !strings.HasSuffix(got.Name, ".csv") {
		t.Fatalf("csv: %+v", got)
	}
	records, err := csv.NewReader(bytes.NewReader(one)).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("csv %q: %v", one, err)
	}
	// Several as a zip of CSV files.
	z, got := b.exportOf(h, 4, message{Format: FormatCSV, Database: database, Objects: objects})
	if got.Type != "exported" || !strings.HasSuffix(got.Name, ".zip") {
		t.Fatalf("zip: %+v", got)
	}
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil || len(zr.File) != len(objects) {
		t.Fatalf("zip: %v", err)
	}
	// The rows of a query, as typed, as CSV.
	d := dialects[h.prot]
	if d == nil {
		d = dialects[MySQL]
	}
	q, got := b.exportOf(h, 6, message{Format: FormatCSV, Database: database, SQL: "SELECT * FROM " + d.qualified(objects[0]) + " ;\n"})
	if got.Type != "exported" || !strings.HasSuffix(got.Name, "query.csv") || !bytes.Equal(q, one) {
		t.Fatalf("query: %+v\n%q\n%q", got, q, one)
	}
	// Too large: refused, and recorded as failed.
	h.wb.ExportMax = 100
	if _, got := b.exportOf(h, 5, message{Format: FormatSQL, Database: database, Objects: objects}); got.Code != "EXPORT_TOO_LARGE" {
		t.Fatalf("too large: %+v", got)
	}
	h.wb.ExportMax = 0
	// The statements went through the gateway, marked.
	_, statements := h.cp.snapshot()
	if !slices.ContainsFunc(statements, func(s string) bool { return strings.HasSuffix(s, browseMark) && strings.HasPrefix(s, "SELECT ") }) {
		t.Fatalf("export statements not recorded: %q", statements)
	}
	drop()
	restore(string(file))
	if after := dump(); !slices.Equal(before, after) {
		t.Fatalf("restored\n%s\nfrom\n%s\nto\n%q\nnot\n%q", "", file, after, before)
	}
}

// TestExportPostgreSQL exports through the gateway's PostgreSQL server
// and restores the file.
func TestExportPostgreSQL(t *testing.T) {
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
	role, schema := fmt.Sprintf("wbx_%d", suffix), fmt.Sprintf("exp %d", suffix)
	const password = "workbench pass"
	qs := pgDialect{}.ident(schema)
	setup := fmt.Sprintf(`SET password_encryption = 'scram-sha-256';
CREATE ROLE %[1]s LOGIN PASSWORD '%[2]s';
CREATE SCHEMA %[3]s;
CREATE TABLE %[3]s.items (id serial PRIMARY KEY, name text NOT NULL UNIQUE, note text, data bytea,
  price numeric(10,2) DEFAULT 0, doubled int GENERATED ALWAYS AS (id * 2) STORED, at timestamptz);
INSERT INTO %[3]s.items (name, note, data, price, at) VALUES
  ('it''s', E'back\\slash\nline', '\x00ff'::bytea, 1.5, '2026-11-22 10:00:00+00'), ('ünï "q"', NULL, NULL, 2, NULL);
CREATE TABLE %[3]s."odd ""t""" (k int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, v text CHECK (v <> 'x'));
INSERT INTO %[3]s."odd ""t""" (v) VALUES ('a'), (NULL);
GRANT USAGE ON SCHEMA %[3]s TO %[1]s;
GRANT SELECT ON ALL TABLES IN SCHEMA %[3]s TO %[1]s;`, role, password, qs)
	if _, err := ac.Exec(ctx, setup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ac.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+qs+" CASCADE; DROP ROLE IF EXISTS "+role)
	})
	u, _ := url.Parse(admin)
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{grant: dbcore.Grant{OrgID: "org", AssetName: "pg", Address: host, Port: p, Username: role,
		CredentialType: "password", ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops}}
	srv := &pg.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: time.Second}
	h := newHarness(t, PostgreSQL, "bob#app@pg", strings.TrimPrefix(u.Path, "/"), cp, srv.Serve)
	dump := func() []string {
		var out []string
		for _, q := range []string{"SELECT row_to_json(x)::text FROM " + qs + ".items x ORDER BY id",
			"SELECT row_to_json(x)::text FROM " + qs + `."odd ""t""" x ORDER BY k`} {
			rows, err := ac.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, got...)
		}
		return out
	}
	roundTrip(t, h, "", []exportObject{{Schema: schema, Table: "items"}, {Schema: schema, Table: `odd "t"`}}, dump,
		func() {
			if _, err := ac.Exec(ctx, "DROP SCHEMA "+qs+" CASCADE"); err != nil {
				t.Fatal(err)
			}
		},
		func(file string) {
			if _, err := ac.Exec(ctx, file); err != nil {
				t.Fatalf("restore: %v\n%s", err, file)
			}
		})
	// The sequences follow the rows.
	var id int
	if err := ac.QueryRow(ctx, "INSERT INTO "+qs+".items (name) VALUES ('next') RETURNING id").Scan(&id); err != nil || id != 3 {
		t.Fatalf("next id %d: %v", id, err)
	}
}

// TestExportMySQL exports through the gateway's MySQL server and restores
// the file: BASTION_TEST_MYSQL_URL, BASTION_TEST_MARIADB_URL.
func TestExportMySQL(t *testing.T) {
	ran := false
	for _, env := range []string{"BASTION_TEST_MYSQL_URL", "BASTION_TEST_MARIADB_URL"} {
		if dsn := os.Getenv(env); dsn != "" {
			ran = true
			t.Run(env, func(t *testing.T) { exportMySQL(t, dsn) })
		}
	}
	if !ran {
		t.Skip("BASTION_TEST_MYSQL_URL and BASTION_TEST_MARIADB_URL not set")
	}
}

func exportMySQL(t *testing.T, dsn string) {
	ctx := t.Context()
	acfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	acfg.MultiStatements = true
	ac, _ := mysqldriver.NewConnector(acfg)
	admin := sql.OpenDB(ac)
	defer func() { _ = admin.Close() }()
	role := fmt.Sprintf("wbx%d", time.Now().UnixNano()%1_000_000_000)
	db := "wbx_" + role
	const password = "workbench pass"
	setup := "CREATE USER '" + role + "'@'%' IDENTIFIED BY '" + password + "'; CREATE DATABASE " + db + "; GRANT SELECT ON " + db + ".* TO '" + role + "'@'%';" +
		"CREATE TABLE " + db + ".items (id int AUTO_INCREMENT PRIMARY KEY, name varchar(50) NOT NULL UNIQUE, note text, data varbinary(10)," +
		" price decimal(10,2) DEFAULT 0, doubled decimal(12,2) AS (price * 2) STORED, at datetime(3), made timestamp(3) NULL DEFAULT CURRENT_TIMESTAMP(3));" +
		"INSERT INTO " + db + ".items (name, note, data, price, at, made) VALUES ('it''s', 'back\\\\slash\\nline', X'00ff', 1.5, '2026-11-22 10:00:00.123', '2020-01-02 03:04:05.678'), ('ünï \"q\"', NULL, NULL, 2, NULL, '2020-01-02 03:04:05.000');" +
		"CREATE TABLE " + db + ".`odd``t` (k int PRIMARY KEY, v text); INSERT INTO " + db + ".`odd``t` VALUES (1, 'a'), (2, NULL);"
	if _, err := admin.ExecContext(ctx, setup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), "DROP USER '"+role+"'@'%'; DROP DATABASE IF EXISTS "+db)
	})
	dcfg := mysqldriver.NewConfig()
	dcfg.User, dcfg.Passwd, dcfg.Net, dcfg.Addr, dcfg.TLSConfig = role, password, "tcp", acfg.Addr, "skip-verify"
	dc, _ := mysqldriver.NewConnector(dcfg)
	direct := sql.OpenDB(dc)
	if err := direct.PingContext(ctx); err != nil {
		t.Fatalf("direct sign-in: %v", err)
	}
	_ = direct.Close()
	host, portText, _ := net.SplitHostPort(acfg.Addr)
	port, _ := strconv.Atoi(portText)
	cp := &fakeCP{grant: dbcore.Grant{OrgID: "org", AssetName: "db", Address: host, Port: port, Username: role, CredentialType: "password",
		ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: noDrops}}
	srv := &mysql.Server{CP: cp, Vault: fakeVault{password}, TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatInterval: time.Second}
	h := newHarness(t, MySQL, "bob#app@db", db, cp, srv.Serve)
	dump := func() []string {
		return rowsText(t, admin, "SELECT id, name, note, hex(data), price, doubled, at, made FROM "+db+".items ORDER BY id",
			"SELECT k, v FROM "+db+".`odd``t` ORDER BY k")
	}
	roundTrip(t, h, db, []exportObject{{Schema: db, Table: "items"}, {Schema: db, Table: "odd`t"}}, dump,
		func() {
			if _, err := admin.ExecContext(ctx, "DROP TABLE "+db+".items, "+db+".`odd``t`"); err != nil {
				t.Fatal(err)
			}
		},
		func(file string) {
			if _, err := admin.ExecContext(ctx, file); err != nil {
				t.Fatalf("restore: %v\n%s", err, file)
			}
		})
}

// rowsText reads rows as text, NULL as \N.
func rowsText(t *testing.T, db *sql.DB, queries ...string) []string {
	t.Helper()
	var out []string
	for _, q := range queries {
		rows, err := db.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			raw := make([]sql.NullString, len(cols))
			ptrs := make([]any, len(cols))
			for i := range raw {
				ptrs[i] = &raw[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			line := make([]string, len(raw))
			for i, v := range raw {
				line[i] = `\N`
				if v.Valid {
					line[i] = v.String
				}
			}
			out = append(out, strings.Join(line, "|"))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	return out
}

func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{
		"":                   "",
		"plain":              "plain",
		"=HYPERLINK(\"x\")":  "'=HYPERLINK(\"x\")",
		"@SUM(A1)":           "'@SUM(A1)",
		"+cmd|' /C calc'!A0": "'+cmd|' /C calc'!A0",
		"-2+3":               "'-2+3",
		"\tx":                "'\tx",
		"-5":                 "-5",
		"+3.25":              "+3.25",
		"-1e3":               "-1e3",
		"2024-01-01":         "2024-01-01",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

// headerSession streams one row under column names that look like formulas.
type headerSession struct{ session }

func (headerSession) stream(_ context.Context, _ string, header func([]column) error, row func([]any) error) error {
	if err := header([]column{{Name: "=HYPERLINK(\"x\")"}, {Name: "id"}}); err != nil {
		return err
	}
	return row([]any{"@SUM(A1)", "1"})
}

func TestCSVHeaderNeutralised(t *testing.T) {
	var b bytes.Buffer
	if err := writeCSV(t.Context(), headerSession{}, "SELECT 1", nil, "SELECT 1", &b); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"'=HYPERLINK(\"x\")", "id"}, {"'@SUM(A1)", "1"}}
	if fmt.Sprint(recs) != fmt.Sprint(want) {
		t.Fatalf("got %q, want %q", recs, want)
	}
}
