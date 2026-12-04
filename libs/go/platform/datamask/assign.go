// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"strings"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// keeps reports whether the statement st could keep values of a result
// where a later statement reads them back under no column's name, or
// under another: the result of SELECT @x := card_number is masked, the
// one of SELECT @x is not. The gateway does not know what a variable
// holds, so that every such statement is refused while a rule applies,
// whether it names a sensitive column or not (SELECT * INTO @a, @b …):
//
//   - an assignment to a user variable: @x := … (MySQL, MariaDB),
//     SELECT @x = …, SELECT @x += … (SQL Server);
//   - INTO a variable or a file: INTO @x, INTO OUTFILE, INTO DUMPFILE;
//   - SET or DECLARE of a variable, in a statement that holds a query:
//     SET @x = (SELECT …), DECLARE @x … = (SELECT …), DECLARE @t TABLE
//     … INSERT INTO @t SELECT …;
//   - set_config (PostgreSQL) with a value that is not a literal;
//   - a statement that writes and reads columns it does not name:
//     INSERT INTO t SELECT * …, CREATE TABLE t AS SELECT * …
//
// A comparison written @x = column in SQL Server reads as an assignment
// and is refused too: column = @x runs.
func keeps(st string, words []word, k cmdpolicy.Kind) bool {
	if k != cmdpolicy.PostgreSQL && strings.Contains(st, ":=") {
		// PostgreSQL has no user variables: there, := names an argument.
		return true
	}
	variable := func(w word) bool { return w.punct == 0 && !w.quoted && strings.HasPrefix(w.text, "@") }
	query, vars, sets := false, false, false
	for i, w := range words {
		if w.punct != 0 {
			continue
		}
		vars = vars || variable(w)
		if strings.EqualFold(w.text, "set_config") && i+1 < len(words) && words[i+1].punct == '(' && !literalArg(words[i+2:], 1) {
			return true
		}
		if w.quoted {
			continue
		}
		switch strings.ToUpper(w.text) {
		case "SELECT", "TABLE", "VALUES", "FROM", "UPDATE":
			query = true
		case "SET", "DECLARE":
			sets = true
		case "INTO":
			if i+1 < len(words) && (variable(words[i+1]) || words[i+1].keyword("OUTFILE") || words[i+1].keyword("DUMPFILE")) {
				return true
			}
		}
	}
	if vars && sets && query {
		return true
	}
	if k == cmdpolicy.SQLServer && query && assignsVariable(st) {
		return true
	}
	return !query1(words) && unnamed(st, k)
}

// literalArg reports whether the argument n (from 0) of the call whose
// arguments start at words is a literal: no word at all, since readings
// blank literals.
func literalArg(words []word, n int) bool {
	depth, arg := 0, 0
	for _, w := range words {
		switch {
		case w.punct == '(':
			depth++
		case w.punct == ')':
			if depth == 0 {
				return arg >= n
			}
			depth--
		case w.punct == ',' && depth == 0:
			arg++
		}
		if arg == n && w.punct != ',' {
			return false
		}
		if arg > n {
			return true
		}
	}
	return false
}

// assignsVariable reports whether st holds @name = or @name op= (T-SQL).
func assignsVariable(st string) bool {
	for i := 0; i < len(st); i++ {
		if st[i] != '@' || i > 0 && identByte(st[i-1]) {
			continue
		}
		j := i + 1
		for j < len(st) && identByte(st[j]) {
			j++
		}
		for j < len(st) && (st[j] == ' ' || st[j] == '\t' || st[j] == '\n' || st[j] == '\r') {
			j++
		}
		if j < len(st) && strings.IndexByte("+-*/%&|^", st[j]) >= 0 {
			j++
		}
		if j < len(st) && st[j] == '=' {
			return true
		}
		i = j - 1
	}
	return false
}

// unnamed reports whether st reads columns it does not name: * or t.*
// (not COUNT(*), not a product), TABLE t.
func unnamed(st string, k cmdpolicy.Kind) bool {
	words := lexMarks(st, k, true)
	at := func(i int) word {
		if i < 0 || i >= len(words) {
			return word{punct: ';'}
		}
		return words[i]
	}
	for i, w := range words {
		prev, next := at(i-1), at(i+1)
		if w.punct != '*' {
			continue
		}
		if prev.punct == '(' && next.punct == ')' && at(i-2).keyword("COUNT") {
			continue
		}
		if prev.punct == '.' || prev.punct == ',' || prev.punct == '(' || prev.keyword("SELECT") || prev.keyword("DISTINCT") || prev.keyword("ALL") ||
			next.punct == ',' || next.punct == ')' || next.punct == ';' || next.keyword("FROM") || next.keyword("INTO") {
			return true
		}
	}
	return false
}
