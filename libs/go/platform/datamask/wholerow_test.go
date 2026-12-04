// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// TestWholeRowRefused: a masked column must not leave in clear inside a
// whole-row value, whose result names no column of the row and whose
// text names none either (SELECT row_to_json(c) FROM customers c).
func TestWholeRowRefused(t *testing.T) {
	s := set(t, Rule{ID: "r1", Name: "Cartes", Priority: 10,
		Columns: []string{"card_number", "*iban*"}, Method: MethodPartial, KeepEnd: 4})
	pg, my, ms, ora := cmdpolicy.PostgreSQL, cmdpolicy.MySQL, cmdpolicy.SQLServer, cmdpolicy.Oracle
	refused := []struct {
		k cmdpolicy.Kind
		q string
	}{
		// The reported statements.
		{pg, "SELECT row_to_json(c) FROM customers c"},
		{pg, "SELECT to_json(c) FROM customers c"},
		{pg, "SELECT json_agg(c) FROM customers c"},
		{pg, "SELECT c FROM customers c"},
		{pg, "SELECT customers FROM customers"},
		// Other spellings of the row.
		{pg, "SELECT to_jsonb(c), jsonb_agg(c), array_agg(c), hstore(c), record_out(c) FROM customers AS c"},
		{pg, "SELECT xmlforest(c) FROM customers c"},
		{pg, "SELECT (c) FROM customers c"},
		{pg, "SELECT c::text FROM customers c"},
		{pg, "SELECT CAST(c AS text) FROM customers c"},
		{pg, "SELECT ROW(c.*) FROM customers c"},
		{pg, "SELECT c.*::text FROM customers c"},
		{pg, "SELECT (c.*)::text FROM customers c"},
		{pg, "SELECT row_to_json(c.*) FROM customers c"},
		{pg, "SELECT row_to_json(customers.*) FROM customers"},
		{pg, `SELECT "c" FROM customers "c"`},
		{pg, `SELECT C FROM customers c`},
		{pg, `SELECT "Customers" FROM "Customers"`},
		{pg, "SELECT public.customers FROM public.customers"},
		{pg, `SELECT row_to_json("public"."customers") FROM "public"."customers"`},
		{pg, "SELECT id, c AS x FROM customers c"},
		{pg, "SELECT 1, c FROM customers c WHERE id = 1"},
		{pg, "SELECT o.id, c FROM orders o JOIN customers c ON c.id = o.customer_id"},
		{pg, "SELECT o.id, c FROM orders o JOIN customers c USING (id)"},
		{pg, "SELECT d FROM orders o JOIN x ON x.id = o.id, customers d"},
		{pg, "SELECT c FROM (customers c JOIN orders o ON true)"},
		{pg, "SELECT c FROM ONLY customers c"},
		// Subqueries, CTEs, functions in FROM.
		{pg, "SELECT x FROM (SELECT c FROM customers c) s"},
		{pg, "SELECT s.x FROM (SELECT c AS x FROM customers c) s"},
		{pg, "SELECT s FROM (SELECT * FROM customers) s"},
		{pg, "SELECT row_to_json(s) FROM (SELECT * FROM customers) AS s"},
		{pg, "WITH s AS (SELECT c FROM customers c) SELECT * FROM s"},
		{pg, "WITH s AS (SELECT * FROM customers) SELECT s FROM s"},
		{pg, "WITH s AS MATERIALIZED (SELECT * FROM customers) SELECT to_json(s) FROM s"},
		{pg, "SELECT (SELECT c) FROM customers c"},
		{pg, "SELECT ARRAY(SELECT c FROM customers c)"},
		{pg, "SELECT x FROM customers c, LATERAL row_to_json(c) x"},
		{pg, "SELECT x FROM customers c CROSS JOIN LATERAL (SELECT c::text) l(x)"},
		{pg, "SELECT v.x FROM customers c, LATERAL (VALUES (c::text)) v(x)"},
		{pg, "SELECT x FROM customers c JOIN LATERAL unnest(ARRAY[c::text]) x ON true"},
		{pg, "SELECT 1 FROM customers c ORDER BY c"},
		{pg, "SELECT id FROM t; SELECT c FROM customers c"},
		// Statements that return rows.
		{pg, "UPDATE customers c SET name = name RETURNING c"},
		{pg, "DELETE FROM customers WHERE false RETURNING customers"},
		{pg, "INSERT INTO customers AS c (name) VALUES ('') RETURNING c"},
		{pg, "UPDATE customers SET name = name RETURNING old"},
		{pg, "UPDATE customers SET name = name RETURNING to_json(new)"},
		// The other dialects.
		{ora, "SELECT JSON_OBJECT(*) FROM customers"},
		{ora, "SELECT JSON_ARRAYAGG(JSON_OBJECT(*)) FROM customers"},
		{ora, "SELECT JSON_OBJECT(c.*) FROM customers c"},
		{ora, "SELECT VALUE(c) FROM customers c"},
		{my, "SELECT JSON_ARRAYAGG(JSON_OBJECT(c.*)) FROM customers c"},
		{ms, "SELECT * FROM customers FOR JSON AUTO"},
		{ms, "SELECT * FROM customers FOR JSON PATH, ROOT('')"},
		{ms, "SELECT * FROM customers FOR XML RAW"},
		{ms, "SELECT *\nFROM customers\nFOR XML AUTO"},
		{ms, "SELECT (SELECT * FROM customers FOR JSON AUTO) AS x"},
		// Columns renamed by position.
		{pg, "SELECT * FROM customers AS s(a, b, c, d)"},
		{pg, "SELECT s.d FROM customers s(a, b, c, d)"},
		{pg, "SELECT d FROM public.customers AS s (a, b, c, d)"},
		{pg, "SELECT o.id, s.d FROM orders o JOIN customers AS s(a, b, c, d) ON s.a = o.customer_id"},
		{pg, "SELECT * FROM (SELECT * FROM customers) AS s(a, b, c, d)"},
		{pg, "SELECT d FROM (SELECT c.* FROM customers c) s(a, b, c, d)"},
		{pg, "SELECT d FROM (TABLE customers) s(a, b, c, d)"},
		{pg, "SELECT d FROM ((SELECT * FROM customers) UNION ALL (SELECT * FROM customers)) s(a, b, c, d)"},
		{pg, "WITH s(a, b, c, d) AS (SELECT * FROM customers) SELECT * FROM s"},
		{pg, "WITH s(a, b, c, d) AS MATERIALIZED (SELECT * FROM customers) SELECT d FROM s"},
		{pg, "WITH x AS (SELECT 1), s(a, b, c, d) AS (TABLE customers) SELECT d FROM s"},
		{pg, "SELECT l.d FROM (SELECT 1) one, LATERAL (SELECT * FROM customers) l(a, b, c, d)"},
		{my, "SELECT d FROM (SELECT * FROM customers) AS s (a, b, c, d)"},
		{ms, "SELECT d FROM (SELECT * FROM customers) AS s (a, b, c, d)"},
		{pg, "CREATE VIEW v(a, b, c, d) AS SELECT * FROM customers"},
	}
	for _, c := range refused {
		if s.Refused(c.q, c.k) == nil {
			t.Errorf("%v: %q runs: a whole row leaves in clear", c.k, c.q)
		}
	}

	// What reads no whole row still runs.
	allowed := []struct {
		k cmdpolicy.Kind
		q string
	}{
		{pg, "SELECT * FROM customers"},
		{pg, "SELECT * FROM customers c"},
		{pg, "SELECT c.* FROM customers c"},
		{pg, "SELECT c.*, o.id FROM customers c JOIN orders o ON o.customer_id = c.id"},
		{pg, "SELECT (c).* FROM customers c"},
		{pg, "SELECT c.id, c.card_number FROM customers AS c WHERE c.id = 1 ORDER BY c.id"},
		{pg, "SELECT public.customers.id FROM public.customers"},
		{pg, "SELECT customers.id FROM customers"},
		{pg, "SELECT count(*), count(c), count(c.*), count(DISTINCT c.id) FROM customers c"},
		{pg, "SELECT id, price * 2, (price * qty) FROM orders o"},
		{pg, "SELECT id FROM a JOIN b USING (id)"},
		{pg, "SELECT id, name FROM a JOIN b USING (id, name) JOIN c x ON x.id = id"},
		{pg, "SELECT o.status FROM orders o JOIN status s ON s.id = o.status_id"},
		{pg, "SELECT created_at, EXTRACT(YEAR FROM created_at) FROM orders"},
		{pg, "SELECT b FROM t WHERE a IS DISTINCT FROM b"},
		{pg, "SELECT name, TRIM(BOTH FROM name), SUBSTRING(name FROM 1 FOR 2) FROM customers"},
		{pg, "SELECT id AS c FROM customers c"},
		{pg, "SELECT CAST(id AS text), id::text FROM customers c"},
		{pg, "WITH s AS (SELECT id FROM customers) SELECT * FROM s"},
		{pg, "WITH s AS (SELECT id FROM customers), u AS MATERIALIZED (SELECT id FROM s) SELECT u.id FROM u JOIN s ON s.id = u.id"},
		{pg, "WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 3) SELECT n FROM s"},
		{pg, "SELECT s.id FROM (SELECT id FROM customers) s"},
		{pg, "SELECT id FROM customers WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = customers.id)"},
		{pg, "SELECT id FROM customers WHERE id IN (SELECT customer_id FROM orders)"},
		{pg, "SELECT g FROM generate_series(1, 3) WITH ORDINALITY AS t(g, n)"},
		{pg, "SELECT k.key FROM docs d, LATERAL jsonb_each(d.doc) AS k(key, value)"},
		{pg, "SELECT id FROM customers c FOR UPDATE OF c"},
		{pg, "SELECT id FROM customers LIMIT 5 OFFSET 2"},
		{pg, "SELECT id FROM a UNION ALL SELECT id FROM b ORDER BY id"},
		{pg, "TABLE customers"},
		{pg, "UPDATE orders o SET qty = 1 WHERE o.id = 2 RETURNING o.id, qty"},
		{pg, "UPDATE orders SET qty = 1 RETURNING old.qty, new.qty"},
		{pg, "INSERT INTO orders (id, qty) VALUES (1, 2) ON CONFLICT (id) DO UPDATE SET qty = excluded.qty RETURNING id"},
		{pg, "INSERT INTO orders (id, qty) SELECT id, qty FROM staging s"},
		{pg, "DELETE FROM orders o USING staging s WHERE s.id = o.id"},
		{pg, "SELECT v.a, v.b FROM (VALUES (1, 2), (3, 4)) AS v(a, b)"},
		{pg, "SELECT * FROM (VALUES (1, 2)) v(a, b)"},
		{pg, "SELECT x FROM unnest(ARRAY[1, 2]) AS t(x)"},
		{pg, "SELECT * FROM unnest(ARRAY[1, 2]) WITH ORDINALITY AS t(x, n)"},
		{pg, "SELECT t.a FROM json_to_recordset('') AS t(a int, b text)"},
		{pg, "SELECT s.n FROM (SELECT count(*) FROM orders) AS s(n)"},
		{pg, "SELECT s.a FROM (SELECT id, name FROM orders) AS s(a, b)"},
		{pg, "WITH s(a, b) AS (SELECT id, qty FROM orders) SELECT a, b FROM s"},
		{pg, "WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 3) SELECT n, n * 2 FROM s"},
		{pg, "INSERT INTO orders AS o (id, qty) VALUES (1, 2)"},
		{pg, "SELECT * FROM orders TABLESAMPLE SYSTEM (10) REPEATABLE (1)"},
		{pg, "SELECT count(*) AS n, max(id) AS m FROM orders"},
		{my, "SELECT `c`.`id`, COUNT(*) FROM `customers` `c` FORCE INDEX (`idx`) GROUP BY `c`.`id`"},
		{my, "INSERT INTO t (a, b) VALUES (1, 2) ON DUPLICATE KEY UPDATE a = VALUES(a), b = b + 1"},
		{my, "SELECT JSON_OBJECT('id', id) FROM customers c"},
		{ms, "SELECT TOP (5) c.id, c.name FROM dbo.customers AS c WITH (NOLOCK) ORDER BY c.id"},
		{ms, "SELECT c.id, x.n FROM customers c CROSS APPLY (SELECT COUNT(*) AS n FROM orders o WHERE o.customer_id = c.id) x"},
		{ms, "SELECT [c].[id] FROM [dbo].[customers] [c] INNER JOIN [orders] [o] ON [o].[cid] = [c].[id]"},
		{ora, "SELECT c.id, COUNT(*) FROM customers c GROUP BY c.id FETCH FIRST 5 ROWS ONLY"},
		{ora, "SELECT LEVEL FROM dual CONNECT BY LEVEL <= 3"},
		{ora, "SELECT JSON_OBJECT('id' VALUE c.id) FROM customers c"},
	}
	for _, c := range allowed {
		if r := s.Refused(c.q, c.k); r != nil {
			t.Errorf("%v: %q refused", c.k, c.q)
		}
	}

	// A keyword the database does not reserve is an alias like another,
	// with or without AS, quoted or not, in any case.
	for _, kw := range []string{"key", "value", "name", "type", "data", "user", "role", "level", "zone", "year", "row", "rows",
		"first", "last", "next", "index", "partition", "of", "skip", "locked", "nowait", "ordinality", "materialized", "recursive",
		"use", "force", "ignore", "quick", "top", "percent", "sample", "repeatable", "output", "qualify", "minus", "apply",
		"connect", "start", "option", "set", "values", "update", "delete", "insert", "merge", "comment", "status", "action",
		"Key", "VALUE", "OutPut", "Set"} {
		for _, c := range []struct {
			k cmdpolicy.Kind
			q string
		}{
			{pg, "SELECT row_to_json(" + kw + ") FROM customers AS " + kw},
			{pg, "SELECT row_to_json(" + kw + ") FROM customers " + kw},
			{pg, "SELECT " + kw + " FROM customers AS " + kw},
			{pg, "SELECT " + kw + " FROM customers " + kw + " WHERE true"},
			{pg, "SELECT " + kw + "::text FROM orders o JOIN customers " + kw + " ON true"},
			{pg, "SELECT to_json(" + kw + ") FROM customers " + kw + ", orders o"},
			{pg, `SELECT row_to_json("` + kw + `") FROM customers AS "` + kw + `"`},
			{pg, `SELECT row_to_json("` + kw + `") FROM customers "` + kw + `"`},
			{my, "SELECT JSON_OBJECT(`" + kw + "`.*) FROM customers AS `" + kw + "`"},
			{ms, "SELECT [" + kw + "] FROM customers [" + kw + "]"},
			{ora, `SELECT VALUE(` + kw + `) FROM customers ` + kw},
		} {
			if s.Refused(c.q, c.k) == nil {
				t.Errorf("%v: %q runs: a whole row leaves in clear", c.k, c.q)
			}
		}
	}
	// The keyword alone, no function. Without AS, DEFAULT and INNER are
	// reserved by the four databases: no table bears them as an alias.
	for _, kw := range []string{"key", "index", "default", "top", "rows", "partition", "inner"} {
		if q := "SELECT " + kw + " FROM customers AS " + kw; s.Refused(q, pg) == nil {
			t.Errorf("%q runs", q)
		}
		if q := "SELECT " + kw + " FROM customers " + kw; kw != "default" && kw != "inner" && s.Refused(q, pg) == nil {
			t.Errorf("%q runs", q)
		}
	}
	// FOR UPDATE OF, FOR SHARE OF name tables: all of them.
	for _, q := range []string{
		"SELECT c.id FROM customers c JOIN orders o ON o.cid = c.id FOR UPDATE OF c, o",
		"SELECT c.id FROM customers c JOIN orders o ON o.cid = c.id FOR SHARE OF c, o NOWAIT",
		"SELECT c.id FROM customers c, orders o, items i FOR NO KEY UPDATE OF c, o, i SKIP LOCKED",
		"UPDATE orders SET qty = 1 WHERE id = 2",
		"INSERT INTO orders VALUES (1, 2), (3, 4)",
		"SELECT id FROM orders o WHERE o.id = 1 FOR UPDATE",
		"SELECT sum(qty) OVER (PARTITION BY cid ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM orders",
	} {
		if s.Refused(q, pg) != nil {
			t.Errorf("%q refused", q)
		}
	}
	if s.Refused("SELECT c.id FROM customers c, orders o FOR UPDATE OF c, row_to_json(o)", pg) == nil || s.Refused("SELECT 1, c FROM customers c FOR UPDATE OF c", pg) == nil {
		t.Error("a row read next to FOR UPDATE OF runs")
	}

	// No rule, no refusal.
	if (&Set{}).Refused("SELECT row_to_json(c) FROM customers c", pg) != nil {
		t.Error("refused without a rule")
	}
}
