// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"regexp"
	"strings"
)

// Statements may carry credentials: ALTER ROLE ... PASSWORD '...', a
// user mapping's OPTIONS (password '...'), dblink's connection strings,
// MySQL's IDENTIFIED BY '...' and SET PASSWORD = '...', SQL Server's
// PASSWORD = N'...' (logins, master keys, certificates, backups) and
// SECRET = '...' (credentials).
// A statement that holds one is recorded with the secret replaced by
// "***" and marked redacted. This is a courtesy to the people who read
// the records, not a guarantee: the server still receives the statement
// unchanged, and SQL can build a secret in ways no pattern sees.

// gap is what may stand between two words of a statement: a space, a
// -- comment to the end of its line, or a /* */ comment.
const gap = `(?:\s|--[^\n]*(?:\n|$)|/\*(?s:.*?)\*/)`

var (
	// What precedes a password literal: PASSWORD (PostgreSQL's roles and
	// user mappings), PASSWORD( or PASSWORD = and names ending in password
	// (MySQL's MASTER_PASSWORD = ...), IDENTIFIED [WITH plugin] BY (MySQL,
	// MariaDB), SET PASSWORD [FOR user] = , and SECRET = (SQL Server's
	// credentials).
	// Comments count as spaces between these words: IDENTIFIED /* c */ BY
	// 'x' is redacted too.
	passwordKeyword = regexp.MustCompile(`(?i)\b(?:\w*password` + gap + `*(?:=` + gap + `*|\(` + gap + `*)?|identified` + gap + `+(?:with` + gap + `+\S+` + gap + `+)?by` + gap + `+|set` + gap + `+password\b[^=;]*=` + gap + `*|secret` + gap + `*=` + gap + `*)`)
	// password=value in a libpq connection string, inside a literal:
	// quoted with doubled quotes (''...'') or bare. A value quoted once is
	// a literal of the statement itself, for passwordKeyword.
	conninfoPassword = regexp.MustCompile(`(?i)(\bpassword\s*=\s*)(''(?:[^']|'''')*''|[^\s'"(),;$][^\s'"(),;]*)`)
	// scheme://user:secret@host.
	uriPassword = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@']+:)([^\s@/']+)@`)
	dollarTag   = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$`)
)

// Dialect is how a server reads string literals.
type Dialect int

const (
	// PostgreSQL reads '...' without backslash escapes (the default
	// standard_conforming_strings), E'...' with them, and $tag$...$tag$.
	PostgreSQL Dialect = iota
	// MySQL and MariaDB read '...' and "..." with backslash escapes (the
	// default, without NO_BACKSLASH_ESCAPES).
	MySQL
	// Redis is a Redis or Valkey command (ADR-0060): its arguments are
	// redacted one by one by the gateway, not as text.
	Redis
	// MongoDB is a MongoDB command (ADR-0064): its credentials are
	// redacted field by field by the gateway, not as text.
	MongoDB
	// SQLServer reads '...' and N'...' with doubled quotes, without
	// backslash escapes (ADR-0065).
	SQLServer
	// Kubernetes is a request of a Kubernetes client, as the gateway
	// renders it (ADR-0072): shell words in single quotes.
	Kubernetes
	// Oracle reads '...' (N'...' alike) with doubled quotes, q'X...X',
	// and passwords after IDENTIFIED BY as names, bare or in "..."
	// (ADR-0088).
	Oracle
)

// RedactStatement replaces the credentials of q, a statement in dialect
// d, with "***".
func RedactStatement(q string, d Dialect) (string, bool) {
	out := q
	if d == Oracle {
		out = redactOracleIdentified(out)
	}
	if d != SQLServer {
		// libpq's connection strings; in T-SQL, password=N'...' is a
		// literal of the statement.
		out = redactConninfo(out)
	}
	out = redactPasswordLiterals(out, d)
	out = uriPassword.ReplaceAllString(out, "${1}***@")
	return out, out != q
}

// redactConninfo replaces the values of conninfoPassword, but not a
// function call such as SET PASSWORD = PASSWORD('...'), whose literal
// is for redactPasswordLiterals.
func redactConninfo(q string) string {
	var b strings.Builder
	last := 0
	for _, m := range conninfoPassword.FindAllStringSubmatchIndex(q, -1) {
		if m[1] < len(q) && q[m[1]] == '(' {
			continue
		}
		b.WriteString(q[last:m[3]])
		b.WriteString("***")
		last = m[1]
	}
	b.WriteString(q[last:])
	return b.String()
}

// redactPasswordLiterals replaces the literal after each keyword, read as
// dialect d reads it, so that a redaction never crosses the end of a
// literal: '...' or "..." with doubled quotes (and backslash escapes in
// MySQL), PostgreSQL's E'...' and $tag$...$tag$. An unclosed literal runs
// to the end of q, as it does when the statement was cut.
func redactPasswordLiterals(q string, d Dialect) string {
	var b strings.Builder
	rest := q
	for {
		loc := passwordKeyword.FindStringIndex(rest)
		if loc == nil {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:loc[1]])
		rest = rest[loc[1]:]
		n := literalLen(rest, d)
		if n == 0 {
			continue
		}
		b.WriteString("'***'")
		rest = rest[n:]
	}
}

// literalLen is the length of the string literal that starts s, or 0.
func literalLen(s string, d Dialect) int {
	switch {
	case strings.HasPrefix(s, "'"), strings.HasPrefix(s, `"`):
		return quotedLen(s, 1, s[0], d == MySQL)
	case (d == SQLServer || d == Oracle) && len(s) > 1 && (s[0] == 'N' || s[0] == 'n') && s[1] == '\'':
		return quotedLen(s, 2, '\'', false)
	case d == PostgreSQL && len(s) > 1 && (s[0] == 'E' || s[0] == 'e') && s[1] == '\'':
		return quotedLen(s, 2, '\'', true)
	case d == PostgreSQL && strings.HasPrefix(s, "$"):
		tag := dollarTag.FindString(s)
		if tag == "" {
			return 0
		}
		if end := strings.Index(s[len(tag):], tag); end >= 0 {
			return len(tag) + end + len(tag)
		}
		return len(s)
	}
	return 0
}

// Oracle's IDENTIFIED BY password [REPLACE old], where each password is
// a name: bare, or quoted with "...". Comments may stand between the
// words.
var (
	oracleIdentified = regexp.MustCompile(`(?i)\bidentified` + gap + `+by` + gap + `*`)
	oracleReplace    = regexp.MustCompile(`(?i)^` + gap + `*replace\b` + gap + `*`)
	oracleName       = regexp.MustCompile(`^(?:"(?:[^"]|"")*"?|[^\s"';]+)`)
)

// redactOracleIdentified replaces the passwords of IDENTIFIED BY ... and
// its REPLACE ..., which Oracle reads as names rather than literals.
func redactOracleIdentified(q string) string {
	var b strings.Builder
	rest := q
	for {
		loc := oracleIdentified.FindStringIndex(rest)
		if loc == nil {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:loc[1]])
		rest = rest[loc[1]:]
		n := len(oracleName.FindString(rest))
		if n == 0 {
			continue
		}
		b.WriteString("***")
		rest = rest[n:]
		if r := oracleReplace.FindString(rest); r != "" {
			if n := len(oracleName.FindString(rest[len(r):])); n > 0 {
				b.WriteString(rest[:len(r)])
				b.WriteString("***")
				rest = rest[len(r)+n:]
			}
		}
	}
}

// quotedLen scans a literal quoted with q from i, just after its opening
// quote; backslash says whether a backslash escapes the next character.
func quotedLen(s string, i int, q byte, backslash bool) int {
	for i < len(s) {
		switch {
		case backslash && s[i] == '\\':
			i += 2
		case s[i] == q && i+1 < len(s) && s[i+1] == q:
			i += 2
		case s[i] == q:
			return i + 1
		default:
			i++
		}
	}
	return len(s)
}
