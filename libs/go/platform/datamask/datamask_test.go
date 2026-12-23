// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

func set(t *testing.T, rules ...Rule) *Set {
	t.Helper()
	s, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var (
	cards  = Rule{ID: "r1", Name: "Cartes", Priority: 10, Columns: []string{"card_number", "*iban*"}, Method: MethodPartial, KeepEnd: 4}
	emails = Rule{ID: "r2", Name: "E-mails", Priority: 20, Columns: []string{"email", "e?mail_*"}, Method: MethodEmail}
	phones = Rule{ID: "r3", Name: "Téléphones", Priority: 30, Columns: []string{"phone*"}, Method: MethodRedact}
)

func TestValidate(t *testing.T) {
	for _, r := range []Rule{
		{Columns: nil, Method: MethodRedact},
		{Columns: []string{"*"}, Method: MethodRedact},
		{Columns: []string{"*?*"}, Method: MethodRedact},
		{Columns: []string{" card"}, Method: MethodRedact},
		{Columns: []string{"ca\x01rd"}, Method: MethodRedact},
		{Columns: []string{strings.Repeat("c", MaxPatternBytes+1)}, Method: MethodRedact},
		{Columns: []string{"card"}, Method: "shuffle"},
		{Columns: []string{"card"}, Method: MethodPartial},
		{Columns: []string{"card"}, Method: MethodPartial, KeepEnd: MaxKeep + 1},
		{Columns: []string{"card"}, Method: MethodRedact, KeepEnd: 4},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("%+v: accepted", r)
		}
	}
	for _, r := range []Rule{cards, emails, phones, {Columns: []string{"x"}, Method: MethodHash}} {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
}

func TestMask(t *testing.T) {
	for _, c := range []struct {
		r    Rule
		in   string
		want string
	}{
		{cards, "4111111111111111", "************1111"},
		{Rule{Method: MethodPartial, KeepStart: 2, KeepEnd: 2}, "+41791234567", "+4********67"},
		{Rule{Method: MethodPartial, KeepStart: 8, KeepEnd: 8}, "123456", "12**56"}, // never two thirds
		{cards, "12", Redacted},
		{Rule{Method: MethodPartial, KeepEnd: 4}, "ÉÉÉÉÉÉ", "****ÉÉ"},
		{emails, "jeanne.dupont@example.com", "j***@example.com"},
		{emails, "élise@exemple.ch", "é***@exemple.ch"},
		{emails, "not an address", Redacted},
		{emails, "@example.com", Redacted},
		{emails, "a@b@c", Redacted},
		{phones, "+41 79 123 45 67", Redacted},
		{phones, "", Redacted},
		{Rule{Method: MethodRedact, MaskText: "[masqué]"}, "secret", "[masqué]"},
		{Rule{Method: MethodPartial, KeepEnd: 2, MaskText: "#"}, "123456", "####56"},
		{Rule{Method: MethodEmail, MaskText: "•"}, "jeanne@example.com", "j•••@example.com"},
		{Rule{Method: MethodEmail, MaskText: "XX"}, "nope", "XX"},
	} {
		if got := c.r.Mask(c.in); got != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.r.Method, c.in, got, c.want)
		}
	}
	h := Rule{ID: "a", Method: MethodHash}
	if x, again := h.Mask("x"), h.Mask("x"); x != again || x == h.Mask("y") || len(x) != 16 {
		t.Error("hash: not a stable 16-digit digest")
	}
	if other := (Rule{ID: "b", Method: MethodHash}); other.Mask("x") == h.Mask("x") {
		t.Error("hash: not salted by the rule")
	}
}

func TestMaskText(t *testing.T) {
	for _, bad := range []string{"\x00", "a\nb", "123456789012345678901234567890123"} {
		if (Rule{Method: MethodRedact, Columns: []string{"x"}, MaskText: bad}).Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := (Rule{Method: MethodRedact, Columns: []string{"x"}, MaskText: "***"}).Validate(); err != nil {
		t.Error(err)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, name string
		ok      bool
	}{
		{"card_number", "card_number", true},
		{"*iban*", "customer_iban_ch", true},
		{"*iban*", "iban", true},
		{"phone*", "phone", true},
		{"phone*", "phones_home", true},
		{"phone*", "telephone", false},
		{"e?mail_*", "e-mail_pro", true},
		{"e?mail_*", "email_pro", false},
		{"a*b*c", "aXbYbZc", true},
		{"a*b*c", "aXbYbZ", false},
	} {
		if glob(c.p, c.name) != c.ok {
			t.Errorf("glob(%q, %q) != %v", c.p, c.name, c.ok)
		}
	}
	s := set(t, cards)
	if s.Column("CARD_NUMBER") == nil || s.Column("Customer_IBAN") == nil {
		t.Error("column names are matched regardless of case")
	}
}

func names(plan []*Rule) []string {
	out := make([]string, len(plan))
	for i, r := range plan {
		if r != nil {
			out[i] = r.Name
		}
	}
	return out
}

func TestPlan(t *testing.T) {
	s := set(t, phones, emails, cards)
	for _, c := range []struct {
		k       cmdpolicy.Kind
		query   string
		columns []string
		want    string // the rule names, "-" for none
	}{
		{cmdpolicy.PostgreSQL, "SELECT * FROM customers", []string{"id", "name", "email", "card_number"}, "- - E-mails Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT id, name FROM customers WHERE email = 'a@b.c'", []string{"id", "name"}, "- -"},
		{cmdpolicy.PostgreSQL, "SELECT id, email FROM customers ORDER BY email", []string{"id", "email"}, "- E-mails"},
		// Renamed, computed: everything else is masked.
		{cmdpolicy.PostgreSQL, "SELECT id, card_number AS x FROM customers", []string{"id", "x"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT id, substr(c.card_number, 1, 20) FROM customers c", []string{"id", "substr"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT card_number, left(card_number, 6) AS bin FROM customers", []string{"card_number", "bin"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, `SELECT "card_number" AS x FROM customers`, []string{"x"}, "Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT (SELECT email FROM customers LIMIT 1) AS who", []string{"who"}, "E-mails"},
		{cmdpolicy.PostgreSQL, "WITH c AS (SELECT phone AS p FROM customers) SELECT p FROM c", []string{"p"}, "Téléphones"},
		{cmdpolicy.PostgreSQL, "SELECT id FROM a UNION SELECT email FROM b", []string{"id"}, "E-mails"},
		{cmdpolicy.PostgreSQL, "UPDATE customers SET name = 'x' RETURNING email AS e", []string{"e"}, "E-mails"},
		{cmdpolicy.SQLServer, "SELECT TOP 5 [card_number] AS n FROM dbo.customers", []string{"n"}, "Cartes"},
		{cmdpolicy.SQLServer, "DELETE FROM t OUTPUT deleted.email WHERE id = 1", []string{"email"}, "E-mails"},
		// A wildcard beside a renamed one: the counts alone would match.
		{cmdpolicy.PostgreSQL, "SELECT *, card_number AS x FROM customers", []string{"id", "card_number", "x"}, "Cartes Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT *, (SELECT email FROM c LIMIT 1) AS who FROM t", []string{"id", "email", "who"}, "E-mails E-mails E-mails"},
		{cmdpolicy.PostgreSQL, "SELECT *, card_number FROM customers", []string{"id", "card_number", "card_number"}, "- Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT DISTINCT c.email, id FROM customers c", []string{"email", "id"}, "E-mails -"},
		// A function's name, a table's, a literal or a comment names no column.
		{cmdpolicy.PostgreSQL, "SELECT id FROM phones", []string{"id"}, "-"},
		{cmdpolicy.PostgreSQL, "SELECT phone_format(id) FROM t", []string{"phone_format"}, "Téléphones"},
		{cmdpolicy.PostgreSQL, "SELECT 'email' AS kind, id FROM t -- email", []string{"kind", "id"}, "- -"},
		{cmdpolicy.PostgreSQL, "SELECT phones.id FROM phones", []string{"id"}, "-"},
		// extract(… FROM …) does not end the select list.
		{cmdpolicy.PostgreSQL, "SELECT extract(year FROM d), email AS e FROM t", []string{"date_part", "e"}, "E-mails E-mails"},
		// MySQL: a literal read with and without backslash escapes.
		{cmdpolicy.MySQL, `SELECT 'a\', email AS e FROM t -- '`, []string{"a\\", "e"}, "E-mails E-mails"},
		{cmdpolicy.MySQL, `SELECT 'it\'s', email AS e FROM t`, []string{"it's", "e"}, "E-mails E-mails"},
		// A keyword that ends a list, used as an alias (PT3-DB-01).
		{cmdpolicy.PostgreSQL, "SELECT 1 minus, card_number x FROM t", []string{"minus", "x"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT 1 AS minus, card_number AS x FROM t", []string{"minus", "x"}, "Cartes Cartes"},
		{cmdpolicy.MySQL, "SELECT 1 window, 2 having, email e FROM t", []string{"window", "having", "e"}, "E-mails E-mails E-mails"},
		{cmdpolicy.PostgreSQL, "SELECT 1 offset, (SELECT email FROM c LIMIT 1) w FROM t", []string{"offset", "w"}, "E-mails E-mails"},
		{cmdpolicy.PostgreSQL, "SELECT id, 1 qualify, phone FROM t", []string{"id", "qualify", "phone"}, "- - Téléphones"},
		{cmdpolicy.PostgreSQL, "SELECT card_number minus, id FROM t", []string{"minus", "id"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, "SELECT id, 1 minus FROM t WHERE email = 'a'", []string{"id", "minus"}, "- -"},
		// A name written with Unicode escapes (W5-DB-01).
		{cmdpolicy.PostgreSQL, `SELECT U&"\0063ard_number" AS x FROM t`, []string{"x"}, "Cartes"},
		{cmdpolicy.PostgreSQL, `SELECT id, u&"\+000063ard_number" x FROM t`, []string{"id", "x"}, "Cartes Cartes"},
		{cmdpolicy.PostgreSQL, `SELECT U&"card\005fnumber" FROM t`, []string{"card_number"}, "Cartes"},
		{cmdpolicy.PostgreSQL, `SELECT MENU&"x", id FROM t`, []string{"?column?", "id"}, "- -"},
		// An export of named columns.
		{cmdpolicy.PostgreSQL, "", []string{"id", "email"}, "- E-mails"},
	} {
		if got := strings.Join(dash(names(s.Plan(c.query, c.k, c.columns))), " "); got != c.want {
			t.Errorf("%q %v: %q, want %q", c.query, c.columns, got, c.want)
		}
	}
	var empty *Set
	if p := empty.Plan("SELECT card_number AS x", cmdpolicy.PostgreSQL, []string{"x"}); p[0] != nil {
		t.Error("no rule masks nothing")
	}
}

func dash(ss []string) []string {
	for i, s := range ss {
		if s == "" {
			ss[i] = "-"
		}
	}
	return ss
}

func TestRefused(t *testing.T) {
	s := set(t, cards, emails)
	for _, c := range []struct {
		k     cmdpolicy.Kind
		query string
		ok    bool
	}{
		{cmdpolicy.PostgreSQL, "SELECT email FROM t", true},
		{cmdpolicy.PostgreSQL, "SELECT id FROM t FOR UPDATE", true},
		{cmdpolicy.PostgreSQL, "SELECT email FROM t FOR UPDATE", true},
		{cmdpolicy.PostgreSQL, "SELECT replace(email, '@', ' at ') FROM t", true},
		{cmdpolicy.PostgreSQL, "UPDATE t SET name = 'x' WHERE id = 1", true},
		{cmdpolicy.PostgreSQL, "INSERT INTO t (id) VALUES (1) ON CONFLICT DO NOTHING", true},
		{cmdpolicy.PostgreSQL, "EXPLAIN SELECT email FROM t", true},
		{cmdpolicy.PostgreSQL, "UPDATE t SET note = email", false},
		{cmdpolicy.PostgreSQL, "INSERT INTO t2 SELECT email FROM t", false},
		{cmdpolicy.PostgreSQL, "CREATE VIEW v AS SELECT email AS x FROM t", false},
		{cmdpolicy.PostgreSQL, "CREATE TABLE x AS SELECT card_number FROM t", false},
		{cmdpolicy.PostgreSQL, "SELECT email INTO t2 FROM t", false},
		{cmdpolicy.PostgreSQL, "PREPARE s AS SELECT 1", false},
		{cmdpolicy.PostgreSQL, "DO $$ BEGIN CREATE TABLE x AS SELECT email FROM t; END $$", false},
		{cmdpolicy.PostgreSQL, "DECLARE c CURSOR FOR SELECT email FROM t", false},
		{cmdpolicy.PostgreSQL, "SELECT query_to_xml('select ema' || 'il as x from t', true, false, '')", false},
		{cmdpolicy.PostgreSQL, "SELECT 1; UPDATE t SET note = email", false},
		{cmdpolicy.PostgreSQL, `SELECT "query_to_xml"('select card_number from t', true, false, '')`, false},
		{cmdpolicy.PostgreSQL, `SELECT pg_catalog."QUERY_TO_XML"('x', true, false, '')`, false},
		{cmdpolicy.PostgreSQL, `SELECT "query_to_xml" FROM t`, true},
		{cmdpolicy.SQLServer, "EXEC('SELECT ema' + 'il AS x FROM t')", false},
		{cmdpolicy.SQLServer, "EXEC sp_executesql N'SELECT 1'", false},
		{cmdpolicy.SQLServer, "DECLARE @q nvarchar(100) = 'x'\nEXEC @q", false},
		{cmdpolicy.SQLServer, "EXEC sp_help 'dbo.t'", true},
		// One statement over several lines (PT3-GWENTERPRISE-01).
		{cmdpolicy.SQLServer, "INSERT INTO scratch\nSELECT card_number FROM customers", false},
		{cmdpolicy.SQLServer, "INSERT INTO scratch\r\nSELECT card_number FROM customers", false},
		{cmdpolicy.SQLServer, "SELECT card_number\nINTO scratch FROM customers", false},
		{cmdpolicy.SQLServer, "SELECT 1\nSELECT card_number FROM customers", true},
		{cmdpolicy.MySQL, "SELECT email INTO @v FROM t", false},
		{cmdpolicy.MySQL, "PREPARE s FROM @q", false},
		{cmdpolicy.Oracle, "BEGIN EXECUTE IMMEDIATE 'select 1 from dual'; END;", false},
		{cmdpolicy.Oracle, "SELECT email FROM t", true},
		// Unicode escapes (W5-DB-01).
		{cmdpolicy.PostgreSQL, `INSERT INTO x SELECT U&"\0063ard_number" FROM t`, false},
		{cmdpolicy.PostgreSQL, `SELECT U&"\0065mail" INTO x FROM t`, false},
		{cmdpolicy.PostgreSQL, `SELECT U&"!0063ard_number" UESCAPE '!' AS x FROM t`, false},
		{cmdpolicy.PostgreSQL, `SELECT U&"\0069d" FROM t`, true},
	} {
		if got := s.Refused(c.query, c.k) == nil; got != c.ok {
			t.Errorf("%q: may run %v, want %v", c.query, got, c.ok)
		}
	}
	var empty *Set
	if empty.Refused("EXEC('x')", cmdpolicy.SQLServer) != nil {
		t.Error("no rule refuses nothing")
	}
}

// U&"…" is a unicode name to PostgreSQL only: to MySQL and SQL Server it
// is the column U in a bitwise AND, which stays a column (W5-DB-01).
func TestUnicodeNamesArePostgreSQLOnly(t *testing.T) {
	s := set(t, Rule{ID: "r4", Name: "U", Priority: 10, Columns: []string{"u"}, Method: MethodRedact})
	for _, k := range []cmdpolicy.Kind{cmdpolicy.MySQL, cmdpolicy.SQLServer, cmdpolicy.Oracle} {
		if got := s.Plan(`SELECT U&"18446744073709551615" AS x FROM t`, k, []string{"x"}); got[0] == nil {
			t.Errorf("%v: U&\"…\" AS x not masked", k)
		}
	}
	if got := s.Plan(`SELECT U&"\0075" AS x FROM t`, cmdpolicy.PostgreSQL, []string{"x"}); got[0] == nil {
		t.Error(`PostgreSQL: U&"\0075" AS x not masked`)
	}
}
