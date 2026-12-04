// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"strings"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Keywords after which a statement names its tables: what follows, at
// the same depth, names tables and their aliases, not values.
var tableStarts = map[string]bool{
	"FROM": true, "JOIN": true, "APPLY": true, "UPDATE": true, "INTO": true, "USING": true, "DELETE": true,
}

// Keywords that end the naming of tables.
var tableEnds = map[string]bool{
	"WHERE": true, "SET": true, "GROUP": true, "ORDER": true, "HAVING": true, "LIMIT": true, "UNION": true,
	"EXCEPT": true, "INTERSECT": true, "MINUS": true, "WINDOW": true, "RETURNING": true, "OUTPUT": true,
	"VALUES": true, "OFFSET": true, "FETCH": true, "FOR": true, "QUALIFY": true, "CONNECT": true, "START": true,
	"OPTION": true, "WHEN": true,
}

// Keywords found among the names of tables, which name none.
var tableWords = map[string]bool{
	"AS": true, "ONLY": true, "LATERAL": true, "INNER": true, "LEFT": true, "RIGHT": true, "FULL": true,
	"OUTER": true, "CROSS": true, "NATURAL": true, "STRAIGHT_JOIN": true, "TABLESAMPLE": true, "SAMPLE": true,
	"WITH": true, "PARTITION": true, "USE": true, "FORCE": true, "IGNORE": true, "INDEX": true, "KEY": true,
	"TABLE": true, "OF": true, "NOWAIT": true, "SKIP": true, "LOCKED": true, "DEFAULT": true, "ORDINALITY": true,
	"ROWS": true, "NOT": true, "MATERIALIZED": true, "RECURSIVE": true, "PIVOT": true, "UNPIVOT": true,
	"LOW_PRIORITY": true, "QUICK": true, "TOP": true, "PERCENT": true, "REPEATABLE": true,
}

// Keywords of the naming of tables that are reserved everywhere: no
// table bears them as an alias. Any other keyword may be one (FROM t AS
// key, FROM t output): it is then an alias as well, read as one.
var reservedTableWords = map[string]bool{
	"AS": true, "ONLY": true, "LATERAL": true, "INNER": true, "LEFT": true, "RIGHT": true, "FULL": true,
	"OUTER": true, "CROSS": true, "NATURAL": true, "STRAIGHT_JOIN": true, "TABLESAMPLE": true, "WITH": true,
	"TABLE": true, "NOT": true, "DEFAULT": true,
}

// Keywords that start or end the naming of tables and that a table may
// bear as an alias without AS, where the database does not reserve them.
var aliasKeywords = map[string]bool{
	"OUTPUT": true, "QUALIFY": true, "MINUS": true, "APPLY": true, "CONNECT": true, "START": true, "OPTION": true,
	"SET": true, "VALUES": true, "UPDATE": true, "DELETE": true,
}

// Where a level of parentheses stands.
const (
	inValues = iota // expressions
	inTables        // the names of tables: FROM, JOIN, UPDATE, INTO…
	inOn            // a join condition: a comma or a JOIN names tables again
)

// wholeRow reports whether the statement st reads a whole row as one
// value. The names of a row's columns then never reach the gateway: not
// in the text, not in the result, whose one column is named after the
// function or the alias. The gateway does not know which table holds a
// sensitive column, so that every such statement is refused while a rule
// applies:
//
//   - a table or an alias of the statement used as a value, alone or
//     under its schema: SELECT c FROM customers c, row_to_json(c),
//     json_agg(c), (c), c::text, public.customers, RETURNING c, at any
//     depth (a subquery, a CTE, a function in FROM, a condition);
//   - t.* as a value: row_to_json(t.*), ROW(t.*), (t.*), t.*::text;
//   - * as the argument of a function other than COUNT: JSON_OBJECT(*);
//   - FOR JSON and FOR XML (SQL Server), which fold rows into one value;
//   - columns renamed by position, which then bear no name a rule
//     matches: a list of columns after the alias of a table (FROM t AS
//     s(a, b)), and, in a statement that reads columns it does not name
//     (*, TABLE t), after the alias of a subquery or the name of a CTE
//     or view (WITH s(a, b) AS (SELECT * …)). Without *, the columns are
//     named in the text and Plan masks the result. The list after a
//     function or VALUES (unnest(x) AS t(a), (VALUES …) AS v(a, b))
//     renames no column of a table and stays allowed.
//
// count(c) and count(*) return no value of the row and stay allowed. A
// column that bears the name of a table or of an alias of its statement
// reads as one (SELECT status FROM status): qualifying it (s.status)
// tells them apart.
func wholeRow(st string, k cmdpolicy.Kind) bool {
	words := lexMarks(st, k, true)
	type level struct {
		state int
		// query: SELECT or a statement that names tables was seen, so
		// that FROM names tables (not EXTRACT(YEAR FROM x)).
		query bool
		// fn is the function whose arguments the level holds, upper case.
		fn string
		// sub: a subquery other than VALUES. insert: the columns of an
		// INSERT may follow its table.
		sub, insert bool
	}
	type ref struct {
		name, qualifier string
		qualified       bool
	}
	levels := []level{{}}
	names := map[string]bool{}
	var refs []ref
	// renamed: a subquery or a CTE names its columns by position; star:
	// the statement reads columns it does not name (*, TABLE t).
	renamed, star := false, false
	locks := false               // in the list of tables of FOR UPDATE OF, FOR SHARE OF
	closed := map[int]bool{}     // closing parentheses of subqueries
	plain := func(w word) bool { // a name, not a keyword of the naming of tables
		if w.punct != 0 || w.text == "" {
			return false
		}
		up := strings.ToUpper(w.text)
		return w.quoted || !tableWords[up] && !tableStarts[up] && !tableEnds[up]
	}
	// match[i]: the parenthesis that closes words[i], computed once so that
	// deeply nested expressions are not rescanned for every opening one.
	match := make([]int, len(words))
	var open []int
	for j := range words {
		switch words[j].punct {
		case '(':
			match[j] = len(words)
			open = append(open, j)
		case ')':
			if n := len(open); n > 0 {
				match[open[n-1]] = j
				open = open[:n-1]
			}
		}
	}
	closeOf := func(i int) int { return match[i] }
	at := func(i int) word {
		if i < 0 || i >= len(words) {
			return word{punct: ';'}
		}
		return words[i]
	}
	subquery := func(i int) bool {
		w := at(i)
		return w.keyword("SELECT") || w.keyword("WITH") || w.keyword("VALUES")
	}
	for i, w := range words {
		l := &levels[len(levels)-1]
		prev, next := at(i-1), at(i+1)
		switch w.punct {
		case '(':
			child := level{}
			if plain(prev) && !l.insert {
				if l.state == inTables {
					// An alias and its list of columns: FROM t AS s(a, b).
					of := i - 2
					if at(of).keyword("AS") {
						of--
					}
					switch {
					case plain(at(of)):
						return true // a table's columns, renamed by position
					case closed[of]:
						renamed = true
					}
				} else if j := closeOf(i); at(j+1).keyword("AS") && (at(j+2).punct == '(' || at(j+2).keyword("MATERIALIZED") ||
					at(j+2).keyword("NOT") || subquery(j+2) || at(j+2).keyword("TABLE")) {
					renamed = true // WITH s(a, b) AS (…), CREATE VIEW v(a, b) AS …
				}
			}
			child.sub = at(i+1).keyword("SELECT") || at(i+1).keyword("WITH") || at(i+1).keyword("TABLE") || at(i+1).punct == '(' && !plain(prev)
			switch {
			case prev.punct == 0 && (prev.quoted || !tableWords[strings.ToUpper(prev.text)] && !tableStarts[strings.ToUpper(prev.text)]):
				child.fn = strings.ToUpper(prev.text) // a function's arguments, or an alias's columns
			case prev.keyword("USING") && !subquery(i+1):
				// JOIN … USING (columns)
			case l.state == inTables:
				child.state = inTables // FROM (a JOIN b ON …)
			}
			levels = append(levels, child)
			continue
		case ')':
			closed[i] = l.sub
			if len(levels) > 1 {
				levels = levels[:len(levels)-1]
			}
			continue
		case ';':
			levels = append(levels[:0], level{})
			continue
		case ',':
			if l.state == inOn {
				l.state = inTables
			}
			continue
		case '*':
			if l.fn != "COUNT" && (prev.punct == '.' || next.punct == ',' || next.punct == ')' || next.punct == ';' || next.keyword("FROM")) {
				star = true
			}
			switch {
			case l.fn == "COUNT":
			case prev.punct == '.' && (next.punct == ':' || !l.query):
				return true // t.*::text, ROW(t.*), (t.*)
			case prev.punct == '(' && l.fn != "":
				return true // JSON_OBJECT(*)
			}
			continue
		case '.', ':':
			continue
		}
		up := strings.ToUpper(w.text)
		if l.state == inTables && prev.keyword("AS") && w.text != "" && next.punct != '.' {
			// What follows AS is an alias, whatever the word: FROM t AS key.
			names[strings.ToLower(w.text)] = true
			continue
		}
		if !w.quoted && (tableStarts[up] || tableEnds[up]) {
			follows := next.punct == ',' || next.punct == ')' || next.punct == ';' ||
				next.punct == 0 && !next.quoted && (tableStarts[strings.ToUpper(next.text)] || tableEnds[strings.ToUpper(next.text)] ||
					tableWords[strings.ToUpper(next.text)] || next.keyword("ON"))
			switch {
			case l.state == inTables && aliasKeywords[up] && (plain(prev) || prev.punct == ')') && follows && (up != "START" || !next.keyword("WITH")):
				// An alias without AS: FROM customers output, FROM t set JOIN …
				names[strings.ToLower(w.text)] = true
				continue
			case l.state != inTables && l.fn != "COUNT" &&
				(prev.punct == '(' || prev.punct == ',' || prev.keyword("SELECT") || prev.keyword("DISTINCT") || prev.keyword("ALL") || prev.keyword("RETURNING")) &&
				(next.punct == ')' || next.punct == ',' || next.punct == ':' || next.punct == ';' || next.keyword("FROM") || next.keyword("AS")):
				// Such an alias used as a value: row_to_json(output).
				refs = append(refs, ref{name: strings.ToLower(w.text)})
				continue
			}
		}
		if !w.quoted {
			switch up {
			case "SELECT":
				l.query, l.state, l.insert = true, inValues, false
				continue
			case "INSERT":
				l.query, l.insert = true, true
			case "MERGE", "UPDATE", "DELETE":
				l.query = true
			case "VALUES":
				l.insert = false
			case "TABLE":
				if next.punct == 0 && (prev.punct == '(' || prev.punct == ';' || prev.keyword("AS") || prev.keyword("MATERIALIZED") ||
					prev.keyword("ALL") || prev.keyword("UNION") || prev.keyword("EXCEPT") || prev.keyword("INTERSECT")) {
					star = true // TABLE t reads every column of t
				}
			case "FOR":
				if next.keyword("JSON") || next.keyword("XML") {
					return true
				}
			case "RETURNING":
				if k == cmdpolicy.PostgreSQL {
					// The rows before and after the statement.
					names["old"], names["new"] = true, true
				}
			case "ON":
				if l.state == inTables {
					l.state = inOn
				}
				continue
			}
			if tableStarts[up] {
				switch {
				case up == "FROM" && (!l.query || prev.keyword("DISTINCT")):
					// EXTRACT(YEAR FROM x), a IS DISTINCT FROM b
				case up == "USING" && next.punct == '(' && !subquery(i+2):
					// JOIN … USING (columns)
				case up == "UPDATE" && (prev.keyword("FOR") || prev.keyword("KEY")):
					// FOR UPDATE, ON DUPLICATE KEY UPDATE a = …
					l.state = inValues
				default:
					l.state = inTables
				}
				continue
			}
			if tableEnds[up] {
				l.state = inValues
				continue
			}
			if l.state == inTables && tableWords[up] {
				if !reservedTableWords[up] && next.punct != '.' {
					names[strings.ToLower(w.text)] = true // FROM customers key
				}
				continue
			}
			if up[0] >= '0' && up[0] <= '9' {
				continue
			}
		}
		if w.text == "" || next.punct == '.' {
			continue // a qualifier
		}
		name := strings.ToLower(w.text)
		if l.state == inTables {
			names[name] = true // INTO t AS c (columns) too
			continue
		}
		switch {
		case next.punct == '(':
			continue // a function
		case prev.punct == '(' && next.punct == ')' && at(i+2).punct == '.':
			continue // (c).name, (c).*: columns of c
		case l.fn == "COUNT":
			continue
		case prev.keyword("AS"):
			continue // the name of a result's column, of a type
		case prev.keyword("OF") && (at(i-2).keyword("UPDATE") || at(i-2).keyword("SHARE")):
			locks = true
			continue // FOR UPDATE OF t
		case locks && prev.punct == ',':
			continue // FOR UPDATE OF t, u
		case next.keyword("AS") && (at(i+2).punct == '(' || at(i+2).keyword("MATERIALIZED") || at(i+2).keyword("NOT")):
			continue // WITH name AS (…)
		}
		locks = false
		r := ref{name: name}
		if prev.punct == '.' {
			r.qualified, r.qualifier = true, strings.ToLower(at(i-2).text)
		}
		refs = append(refs, r)
	}
	for _, r := range refs {
		// t.name is a column of t; schema.name is the table name.
		if names[r.name] && (!r.qualified || !names[r.qualifier]) {
			return true
		}
	}
	return renamed && star
}
