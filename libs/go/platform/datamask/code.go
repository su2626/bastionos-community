// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

// storedCode reports whether a statement creates or changes code the
// server keeps and runs later: a function, procedure, trigger, rule,
// event, package or type body. Its body is a literal the gateway does not
// read (PostgreSQL's 'select card_number from cards' or $$ … EXECUTE … $$),
// and calling it returns the masked columns under the function's name
// (PT5-DB-01). CREATE VIEW and DO were refused already; this closes the
// same road through stored code.
func storedCode(words []word) bool {
	if len(words) < 2 || (!words[0].keyword("CREATE") && !words[0].keyword("ALTER")) {
		return false
	}
	// The object's kind comes within the first words, after modifiers
	// (OR REPLACE, OR ALTER, DEFINER = x@y, TEMPORARY, EDITIONABLE, …).
	for i := 1; i < len(words) && i < 16; i++ {
		w := words[i]
		if w.punct == '(' || w.keyword("AS") || w.keyword("ON") {
			return false
		}
		if w.punct != 0 || w.quoted {
			continue
		}
		switch {
		case w.keyword("FUNCTION"), w.keyword("PROCEDURE"), w.keyword("PROC"),
			w.keyword("TRIGGER"), w.keyword("RULE"), w.keyword("EVENT"),
			w.keyword("PACKAGE"), w.keyword("AGGREGATE"), w.keyword("ROUTINE"):
			return true
		case w.keyword("TYPE"):
			// Oracle's CREATE TYPE BODY holds code; a plain type does not.
			return i+1 < len(words) && words[i+1].keyword("BODY")
		case otherObject[upperASCII(w.text)]:
			return false
		}
	}
	return false
}

// otherObject lists kinds of objects that hold no code: met first, they
// end the search (CREATE TABLE function_log … is a table).
var otherObject = map[string]bool{
	"TABLE": true, "VIEW": true, "INDEX": true, "UNIQUE": true, "SEQUENCE": true,
	"SCHEMA": true, "DATABASE": true, "ROLE": true, "USER": true, "LOGIN": true,
	"MATERIALIZED": true, "EXTENSION": true, "DOMAIN": true, "POLICY": true,
	"PUBLICATION": true, "SUBSCRIPTION": true, "SERVER": true, "STATISTICS": true,
	"TABLESPACE": true, "SYNONYM": true, "COLLATION": true, "CLUSTERED": true,
	"NONCLUSTERED": true, "FULLTEXT": true, "SPATIAL": true,
}

func upperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}
