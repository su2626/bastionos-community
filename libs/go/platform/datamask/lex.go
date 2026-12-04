// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"strings"
	"unicode/utf8"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// word is a token of SQL text read without its literals and comments
// (cmdpolicy.Readings): a bare word, a quoted name, or punctuation.
type word struct {
	text string
	// quoted is set on a quoted name ("…", `…`, […]): never a keyword.
	quoted bool
	punct  byte // '(', ')', ',', ';' or '.'; 0 for a word
}

// name reports whether w can name a column.
func (w word) name() bool { return w.punct == 0 && w.text != "" }

// column reports whether words[i] can name a column: a name not followed
// by a dot (a table or schema that qualifies one) or an opening
// parenthesis (a function).
func column(words []word, i int) bool {
	if !words[i].name() {
		return false
	}
	return i+1 == len(words) || (words[i+1].punct != '.' && words[i+1].punct != '(')
}

// keyword reports whether w is the bare word kw (upper case).
func (w word) keyword(kw string) bool {
	return w.punct == 0 && !w.quoted && strings.EqualFold(w.text, kw)
}

func identByte(c byte) bool {
	return c == '_' || c == '$' || c == '#' || c == '@' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// lex cuts text, as cmdpolicy.Readings returns it for k, into words.
func lex(s string, k cmdpolicy.Kind) []word { return lexMarks(s, k, false) }

// lexMarks is lex; with marks, * and : are words too (punct '*', ':'),
// for wholeRow to tell t.* and a cast apart.
func lexMarks(s string, k cmdpolicy.Kind, marks bool) []word {
	var out []word
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c == '`' || c == '[':
			end := c
			if c == '[' {
				end = ']'
			}
			var b strings.Builder
			j := i + 1
			for j < len(s) {
				if s[j] == end {
					if j+1 < len(s) && s[j+1] == end {
						b.WriteByte(end)
						j += 2
						continue
					}
					j++
					break
				}
				b.WriteByte(s[j])
				j++
			}
			text := b.String()
			if c == '"' && k == cmdpolicy.PostgreSQL && unicodeIdent(s, i) && len(out) > 0 && out[len(out)-1].keyword("U") {
				// U&"\0063ard_number" is card_number to PostgreSQL
				// (W5-DB-01): the U before & is part of the name. Only
				// there: to MySQL or SQL Server, U&"…" is the column U
				// in a bitwise AND, which must stay a column.
				out = out[:len(out)-1]
				text = unescapeUnicode(text)
			}
			out = append(out, word{text: text, quoted: true})
			i = j
		case c == '\'':
			// A literal, blanked to '' by the reading.
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				i = len(s)
			} else {
				i += j + 2
			}
		case identByte(c):
			j := i
			for j < len(s) && identByte(s[j]) {
				j++
			}
			out = append(out, word{text: s[i:j]})
			i = j
		case c == '(' || c == ')' || c == ',' || c == ';' || c == '.' || marks && (c == '*' || c == ':'):
			out = append(out, word{punct: c})
			i++
		default:
			i++
		}
	}
	return out
}

// Keywords that end an output list at its own depth.
var listEnds = map[string]bool{
	"FROM": true, "INTO": true, "WHERE": true, "GROUP": true, "ORDER": true, "HAVING": true, "LIMIT": true,
	"UNION": true, "EXCEPT": true, "INTERSECT": true, "MINUS": true, "WINDOW": true, "VALUES": true, "SELECT": true,
	"OFFSET": true, "FETCH": true, "FOR": true, "QUALIFY": true,
}

// outputs counts the sensitive names of the output lists of text (every
// select list, RETURNING and OUTPUT clause, at any depth), and returns
// the first rule, by order, that one of them matches. loose is set when
// one of them may reach a result under another name or in an expression:
// it is not an item of its own (an alias follows it, or it is in an
// expression), or it is in a list whose values land under the names of
// another (a subquery, a CTE, a later branch of a UNION).
func (s *Set) outputs(text string, k cmdpolicy.Kind) (n int, first *Rule, loose bool) {
	words := lex(text, k)
	type list struct {
		depth int
		// own: the first list at the top of its statement, whose items
		// name the columns of the result.
		own bool
	}
	var open []list
	depth, top := 0, 0
	for i, w := range words {
		switch w.punct {
		case '(':
			depth++
			continue
		case ')':
			depth--
			for len(open) > 0 && open[len(open)-1].depth > depth {
				open = open[:len(open)-1]
			}
			continue
		case ';':
			depth, top, open = 0, 0, open[:0]
			continue
		case ',', '.':
			continue
		}
		if !w.quoted {
			up := strings.ToUpper(w.text)
			if len(open) > 0 && open[len(open)-1].depth == depth && ends(words, i) {
				open = open[:len(open)-1]
			}
			if up == "SELECT" || up == "RETURNING" || up == "OUTPUT" {
				if depth == 0 {
					top++
				}
				open = append(open, list{depth: depth, own: depth == 0 && top == 1})
				continue
			}
		}
		if len(open) == 0 || !column(words, i) {
			continue
		}
		r := s.Column(w.text)
		if r == nil {
			continue
		}
		n++
		if first == nil || less(r, first, s) {
			first = r
		}
		if l := open[len(open)-1]; !l.own || l.depth != depth || !item(words, i) {
			loose = true
		}
	}
	return n, first, loose
}

// item reports whether the name words[i] of an output list is an item of
// its own, maybe qualified (t.card_number), without an alias.
func item(words []word, i int) bool {
	j := i - 1
	for j >= 1 && words[j].punct == '.' && words[j-1].name() {
		j -= 2
	}
	if j < 0 {
		return false
	}
	before := words[j]
	if before.punct != ',' && !before.keyword("SELECT") && !before.keyword("RETURNING") && !before.keyword("OUTPUT") &&
		!before.keyword("DISTINCT") && !before.keyword("ALL") {
		return false
	}
	if i+1 == len(words) {
		return true
	}
	after := words[i+1]
	return after.punct == ',' || after.punct == ';' || after.punct == ')' || ends(words, i+1)
}

// ends reports whether words[i] is a keyword that ends an output list
// there. Such a keyword can also be an alias (SELECT 1 minus, email …,
// SELECT 1 AS window, …): after AS, or before a comma, a closing
// parenthesis, a semicolon or the end, it names a column and the list
// goes on. Taking it for the end of the list would leave the items after
// it uncounted, and their values unmasked (PT3-DB-01).
func ends(words []word, i int) bool {
	w := words[i]
	if w.punct != 0 || w.quoted || !listEnds[strings.ToUpper(w.text)] {
		return false
	}
	if i > 0 && words[i-1].keyword("AS") {
		return false
	}
	if i+1 == len(words) {
		return false
	}
	next := words[i+1].punct
	return next != ',' && next != ')' && next != ';'
}

// less reports whether a comes before b in s.
func less(a, b *Rule, s *Set) bool {
	for i := range s.rules {
		switch &s.rules[i] {
		case a:
			return true
		case b:
			return false
		}
	}
	return false
}

// Statements that only read: what they return is a result, which the
// gateway masks.
var reads = map[string]bool{"SELECT": true, "WITH": true, "TABLE": true, "VALUES": true, "SHOW": true, "DESC": true, "DESCRIBE": true, "EXPLAIN": true}

// Keywords that keep or pass on values elsewhere than in a result, or run
// code the gateway does not read.
var writes = map[string]bool{
	"INTO": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "UPSERT": true, "REPLACE": true,
	"CREATE": true, "ALTER": true, "PREPARE": true, "DECLARE": true, "COPY": true, "EXEC": true, "EXECUTE": true,
	"CALL": true, "DO": true, "SET": true, "LOAD": true, "HANDLER": true, "OUTFILE": true, "DUMPFILE": true,
	"BEGIN": true, "GRANT": true, "LISTEN": true, "NOTIFY": true, "OPENROWSET": true, "OPENQUERY": true, "OPENDATASOURCE": true,
}

// Functions and statements that run SQL text, which the gateway cannot
// read: refused whenever a rule applies.
var dynamic = map[string]bool{
	"SP_EXECUTESQL": true, "SP_PREPARE": true, "SP_PREPEXEC": true, "SP_CURSOROPEN": true, "SP_CURSORPREPARE": true,
	"PREPARE": true, "DBMS_SQL": true, "QUERY_TO_XML": true, "QUERY_TO_XMLSCHEMA": true, "QUERY_TO_XML_AND_XMLSCHEMA": true,
	"CURSOR_TO_XML": true, "DBLINK": true, "DBLINK_EXEC": true, "DBLINK_OPEN": true, "OPENQUERY": true, "OPENROWSET": true,
	"OPENDATASOURCE": true, "XMLQUERY": true,
}

// unicodeIdent reports whether the quoted name at s[i] is written U&"…"
// (PostgreSQL's Unicode escapes): U& right before it, not ending a word.
func unicodeIdent(s string, i int) bool {
	return i >= 2 && s[i-1] == '&' && (s[i-2] == 'U' || s[i-2] == 'u') && (i == 2 || !identByte(s[i-3]))
}

// unescapeUnicode decodes the escapes of a U&"…" name with the default
// escape character: \XXXX, \+XXXXXX and \\. A name with another escape
// character (UESCAPE) is refused instead (dynamicSQL).
func unescapeUnicode(t string) string {
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] != '\\' || i+1 >= len(t) {
			b.WriteByte(t[i])
			continue
		}
		if t[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		n, at := 4, i+1
		if t[i+1] == '+' {
			n, at = 6, i+2
		}
		if at+n > len(t) {
			b.WriteByte(t[i])
			continue
		}
		r, ok := hexRune(t[at : at+n])
		if !ok {
			b.WriteByte(t[i])
			continue
		}
		b.WriteRune(r)
		i = at + n - 1
	}
	return b.String()
}

// hexRune reads h, 4 or 6 hexadecimal digits, as a code point.
func hexRune(h string) (rune, bool) {
	var r rune
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	return r, r <= utf8.MaxRune
}

// dynamicSQL reports whether a statement runs SQL text: one of the
// functions above, EXEC or EXECUTE of a string or a variable (T-SQL),
// EXECUTE IMMEDIATE (PL/SQL).
func dynamicSQL(words []word) bool {
	for i, w := range words {
		if w.punct != 0 {
			continue
		}
		up := strings.ToUpper(w.text)
		if w.quoted {
			// A quoted name calls the same function: "query_to_xml"(…).
			if dynamic[up] && i+1 < len(words) && words[i+1].punct == '(' {
				return true
			}
			continue
		}
		if up == "UESCAPE" {
			return true // U&"…" names with an escape character of their own
		}
		if dynamic[up] || (i == 0 && up == "DO") {
			return true // DO runs a PostgreSQL block, read as a literal
		}
		if (up == "EXEC" || up == "EXECUTE") && i+1 < len(words) {
			next := words[i+1]
			if next.punct == '(' || next.keyword("IMMEDIATE") || (next.punct == 0 && !next.quoted && strings.HasPrefix(next.text, "@")) {
				return true
			}
		}
	}
	return false
}

// query1 reports whether a statement only reads: it starts with a reading
// keyword and holds no keyword that writes (FOR UPDATE, FOR SHARE aside).
func query1(words []word) bool {
	start := 0
	for start < len(words) && words[start].punct == '(' {
		start++
	}
	if start == len(words) || words[start].quoted || !reads[strings.ToUpper(words[start].text)] {
		return false
	}
	for i, w := range words {
		if w.punct != 0 || w.quoted {
			continue
		}
		up := strings.ToUpper(w.text)
		if !writes[up] {
			continue
		}
		if up == "UPDATE" && i > 0 && words[i-1].keyword("FOR") {
			continue // SELECT … FOR UPDATE locks rows, and returns them
		}
		if i+1 < len(words) && words[i+1].punct == '(' {
			continue // a function: replace(…), left(…)
		}
		return false
	}
	return true
}
