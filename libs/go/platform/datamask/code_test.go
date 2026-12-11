// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Stored code under a masking policy (PT5-DB-01): its body is a literal
// the gateway does not read, and calling it returns masked columns.
func TestStoredCodeRefused(t *testing.T) {
	s := set(t, cards)
	for _, c := range []struct {
		k     cmdpolicy.Kind
		query string
		ok    bool
	}{
		{cmdpolicy.PostgreSQL, "create function f() returns setof text language sql as 'select card_number from cards'", false},
		{cmdpolicy.PostgreSQL, "CREATE OR REPLACE FUNCTION g() RETURNS SETOF text LANGUAGE plpgsql AS $$ BEGIN RETURN QUERY EXECUTE 'select card' || '_number from cards'; END $$", false},
		{cmdpolicy.PostgreSQL, "create procedure p() language sql as 'insert into leak select card_number from cards'", false},
		{cmdpolicy.PostgreSQL, "CREATE TRIGGER t AFTER INSERT ON x FOR EACH ROW EXECUTE FUNCTION f()", false},
		{cmdpolicy.PostgreSQL, "CREATE EVENT TRIGGER e ON ddl_command_end EXECUTE FUNCTION f()", false},
		{cmdpolicy.PostgreSQL, "CREATE RULE r AS ON SELECT TO x DO INSTEAD SELECT 1", false},
		{cmdpolicy.PostgreSQL, "CREATE AGGREGATE a (text) (sfunc = textcat, stype = text)", false},
		{cmdpolicy.PostgreSQL, "ALTER FUNCTION f() SECURITY DEFINER", false},
		{cmdpolicy.PostgreSQL, `create function "F"() returns int language sql as 'select 1'`, false},
		{cmdpolicy.MySQL, "CREATE DEFINER=`root`@`%` FUNCTION f() RETURNS TEXT DETERMINISTIC RETURN 'x'", false},
		{cmdpolicy.MySQL, "CREATE EVENT e ON SCHEDULE EVERY 1 HOUR DO SELECT 1", false},
		{cmdpolicy.SQLServer, "CREATE OR ALTER PROC p AS SELECT 1", false},
		{cmdpolicy.SQLServer, "ALTER PROCEDURE p AS SELECT 1", false},
		{cmdpolicy.Oracle, "CREATE OR REPLACE EDITIONABLE PACKAGE BODY pk AS END;", false},
		{cmdpolicy.Oracle, "CREATE OR REPLACE TYPE BODY ty AS END;", false},
		// No code: still allowed.
		{cmdpolicy.PostgreSQL, "CREATE TABLE function_log (id int, procedure text)", true},
		{cmdpolicy.PostgreSQL, "CREATE INDEX i ON x (trigger)", true},
		{cmdpolicy.PostgreSQL, "CREATE TYPE mood AS ENUM ('a', 'b')", true},
		{cmdpolicy.PostgreSQL, "ALTER TABLE x ADD COLUMN event text", true},
		{cmdpolicy.PostgreSQL, "SELECT function, procedure FROM x", true},
	} {
		if got := s.Refused(c.query, c.k) == nil; got != c.ok {
			t.Errorf("%v %q: may run %v, want %v", c.k, c.query, got, c.ok)
		}
	}
	var empty *Set
	if empty.Refused("create function f() returns int language sql as 'select 1'", cmdpolicy.PostgreSQL) != nil {
		t.Error("without a policy, stored code is the database's business")
	}
}
