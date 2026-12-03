// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// generic are the fields every driver adds to a command, which say
// nothing of what it does: they are left out of its record.
var generic = map[string]bool{
	"$db": true, "lsid": true, "$clusterTime": true, "txnNumber": true, "autocommit": true,
	"startTransaction": true, "apiVersion": true, "apiStrict": true, "apiDeprecationErrors": true,
	"$readPreference": true, "signature": true, "$audit": true,
}

// secretFields are the fields of a command that hold a credential, by
// command name (lower case): their values are recorded as ***.
var secretFields = map[string][]string{
	"createuser": {"pwd"},
	"updateuser": {"pwd"},
}

const masked = "***"

// render is the text of a command as the gateway records it and command
// policies read it: its name, its database, then its document and its
// document sequences in relaxed Extended JSON, without the generic
// fields and with credentials as ***. It reports whether a credential
// was masked.
//
//	find shop {"find": "orders", "filter": {"status": "open"}}
//	insert shop {"insert": "orders"} documents: [{"_id": 1}]
func render(m msg) (string, bool) {
	name := commandName(m.body)
	db := ""
	if v, err := m.body.LookupErr("$db"); err == nil {
		db, _ = v.StringValueOK()
	}
	var d bson.D
	if err := bson.Unmarshal(m.body, &d); err != nil {
		return name + " " + quoteDB(db), false
	}
	redacted := false
	secrets := secretFields[strings.ToLower(name)]
	out := make(bson.D, 0, len(d))
	for _, e := range d {
		if generic[e.Key] {
			continue
		}
		for _, s := range secrets {
			if e.Key == s {
				e.Value = masked
				redacted = true
			}
		}
		out = append(out, e)
	}
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(quoteDB(db))
	b.WriteByte(' ')
	b.WriteString(extJSON(out))
	for _, s := range m.seqs {
		b.WriteByte(' ')
		b.WriteString(s.id)
		b.WriteString(": [")
		for i, doc := range s.docs {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(extJSON(doc))
		}
		b.WriteByte(']')
	}
	return b.String(), redacted
}

// quoteDB is a database name as recorded: "" when there is none.
func quoteDB(db string) string {
	if db == "" || strings.ContainsAny(db, " \t\r\n\"") {
		return `"` + strings.NewReplacer(`"`, `\"`, "\r", `\r`, "\n", `\n`, "\t", `\t`).Replace(db) + `"`
	}
	return db
}

// extJSON is v in relaxed Extended JSON, with a space after each colon
// and comma, as mongosh users read it.
func extJSON(v any) string {
	b, err := bson.MarshalExtJSON(v, false, false)
	if err != nil {
		return "{}"
	}
	return spaced(b)
}

// spaced adds a space after the colons and commas of compact JSON that
// are outside its strings.
func spaced(b []byte) string {
	var s strings.Builder
	s.Grow(len(b) + len(b)/8)
	in, esc := false, false
	for _, c := range b {
		s.WriteByte(c)
		switch {
		case esc:
			esc = false
		case in && c == '\\':
			esc = true
		case c == '"':
			in = !in
		case !in && (c == ':' || c == ','):
			s.WriteByte(' ')
		}
	}
	return s.String()
}

// commandRecord is the record of a command: rendered, credentials as
// ***, clipped.
func commandRecord(m msg) dbcore.CommandItem {
	item := dbcore.Statement("", dbcore.MongoDB)
	item.Source = "mongodb"
	text, redacted := render(m)
	item.Command, item.Truncated = dbcore.Clip(text)
	item.Redacted = redacted
	return item
}
