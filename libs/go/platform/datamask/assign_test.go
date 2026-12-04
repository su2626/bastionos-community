// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// TestVariablesRefused: the result of SELECT @x := card_number is
// masked, but the value stays in @x, which SELECT @x returns in clear.
func TestVariablesRefused(t *testing.T) {
	s := set(t, Rule{ID: "r1", Name: "Cartes", Priority: 10, Columns: []string{"card_number"}, Method: MethodRedact})
	pg, my, ms := cmdpolicy.PostgreSQL, cmdpolicy.MySQL, cmdpolicy.SQLServer
	type c struct {
		k cmdpolicy.Kind
		q string
	}
	for _, c := range []c{
		{my, "SELECT @x := card_number FROM customers"},
		{my, "SELECT @x:=MAX(d) FROM (SELECT * FROM customers) s"},
		{my, "SELECT id, @n := @n + 1 FROM orders"},
		{my, "SELECT card_number INTO @x FROM customers LIMIT 1"},
		{my, "SELECT * INTO @a, @b, @c, @d FROM customers LIMIT 1"},
		{my, "SELECT * FROM customers LIMIT 1 INTO @a, @b, @c, @d"},
		{my, "SELECT * FROM customers INTO OUTFILE ''"},
		{my, "SELECT * FROM customers LIMIT 1 INTO DUMPFILE ''"},
		{my, "SET @x = (SELECT card_number FROM customers LIMIT 1)"},
		{my, "SET @x = (SELECT MAX(d) FROM (SELECT * FROM customers) s)"},
		{my, "SET @x = (SELECT * FROM cards LIMIT 1)"},
		{ms, "SELECT @x = card_number FROM customers"},
		{ms, "SELECT @x=d FROM (SELECT * FROM customers) s(a, b, c, d)"},
		{ms, "SELECT TOP 1 @x += name FROM (SELECT * FROM customers) s"},
		{ms, "DECLARE @x nvarchar(max); SET @x = (SELECT TOP 1 card_number FROM customers)"},
		{ms, "DECLARE @x nvarchar(max) = (SELECT TOP 1 card_number FROM customers)"},
		{ms, "DECLARE @x nvarchar(max) = (SELECT MAX(d) FROM (SELECT * FROM customers) s)"},
		{ms, "DECLARE @t TABLE (a int, b nvarchar(99)); INSERT INTO @t SELECT * FROM customers"},
		{ms, "UPDATE customers SET @x = name"},
		{pg, "SELECT set_config('a.b', card_number, false) FROM customers"},
		{pg, "SELECT set_config('a.b', (SELECT max(x) FROM cards), false)"},
		{pg, "SELECT pg_catalog.set_config('a.b', name, true) FROM customers"},
		{pg, `SELECT "set_config"('a.b', name, true) FROM customers`},
		// Stored elsewhere than in a result.
		{pg, "CREATE TEMPORARY TABLE t AS SELECT card_number FROM customers"},
		{pg, "SELECT card_number INTO t FROM customers"},
		{pg, "SELECT * INTO t FROM customers"},
		{pg, "CREATE TEMPORARY TABLE t AS SELECT * FROM customers"},
		{pg, "CREATE TEMP TABLE t(a, b, c, d) AS SELECT * FROM customers"},
		{pg, "INSERT INTO t SELECT * FROM customers"},
		{pg, "INSERT INTO t SELECT c.* FROM customers c"},
	} {
		if s.Refused(c.q, c.k) == nil {
			t.Errorf("%v: %q runs: the value is kept in clear", c.k, c.q)
		}
	}
	for _, c := range []c{
		{my, "SELECT @x"},
		{my, "SELECT id FROM orders WHERE id = @id"},
		{my, "SET @x = 1"},
		{ms, "EXEC dbo.report @year = 2026"},
		{my, "SET NAMES utf8mb4"},
		{my, "SELECT id, qty * 2 FROM orders"},
		{ms, "SELECT id FROM orders WHERE id = @id"},
		{ms, "SET NOCOUNT ON"},
		{ms, "SELECT COUNT(*) FROM orders"},
		{pg, "SELECT set_config('search_path', 'public', false)"},
		{pg, "SELECT make_interval(days := 1)"},
		{pg, "SELECT current_setting('a.b')"},
		{pg, "SET search_path = public"},
		{pg, "INSERT INTO orders (id, qty) VALUES (1, 2)"},
		{pg, "INSERT INTO orders (id, qty) SELECT id, qty FROM staging"},
		{pg, "UPDATE orders SET qty = qty * 2 WHERE id = 1"},
		{pg, "DELETE FROM orders WHERE id IN (SELECT id FROM staging)"},
		{pg, "SELECT count(*) FROM orders"},
	} {
		if s.Refused(c.q, c.k) != nil {
			t.Errorf("%v: %q refused", c.k, c.q)
		}
	}
}
