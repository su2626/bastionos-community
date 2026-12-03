// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"strings"
	"testing"
)

func TestExecution(t *testing.T) {
	q := "UPDATE t SET a = $1, b = $2, c = $3, d = $4 WHERE id = $5"
	params := []Param{
		{Name: "$1", Value: []byte("it's")},
		{Name: "$2", Null: true},
		{Name: "$3", Binary: true, Value: []byte{0xde, 0xad}},
		{Name: "$4", Text: "42"},
		{Name: "$5", Value: []byte{'a', 0xff, 'b'}},
	}
	it := Execution(q, params, PostgreSQL, ParamsTruncated, "")
	want := q + "\n-- parameters: $1 = 'it''s', $2 = NULL, $3 = '\\xdead', $4 = 42, $5 = 'a�b'"
	if it.Command != want || it.Truncated || it.Redacted {
		t.Fatalf("%q %v %v, want %q", it.Command, it.Truncated, it.Redacted, want)
	}
	// No parameters: the statement alone.
	if it := Execution("SELECT 1", nil, PostgreSQL, ParamsTruncated, ""); it.Command != "SELECT 1" {
		t.Errorf("no parameters: %q", it.Command)
	}
	// Values off, and a note.
	if it := Execution(q, params, PostgreSQL, ParamsOff, ""); it.Command != q+"\n-- parameters: 5, values not recorded" {
		t.Errorf("off: %q", it.Command)
	}
	if it := Execution(q, params, PostgreSQL, ParamsTruncated, "unknown"); it.Command != q+"\n-- parameters: unknown" || it.Truncated {
		t.Errorf("note: %q", it.Command)
	}
	// Long values are cut on a character boundary.
	long := Execution(q, []Param{{Name: "$1", Value: []byte(strings.Repeat("é", 200))}, {Name: "$2", Binary: true, Value: make([]byte, 300)}},
		PostgreSQL, ParamsTruncated, "")
	if !long.Truncated || !strings.Contains(long.Command, "$1 = '"+strings.Repeat("é", 128)+"…'") ||
		!strings.Contains(long.Command, "$2 = '\\x"+strings.Repeat("00", MaxParamLen/2)+"…'") {
		t.Errorf("long: %q", long.Command)
	}
	// A statement naming a credential: every value is masked.
	sec := Execution("ALTER USER bob WITH PASSWORD $1", []Param{{Name: "$1", Value: []byte("hunter2")}, {Name: "$2", Null: true}}, PostgreSQL, ParamsTruncated, "")
	if strings.Contains(sec.Command, "hunter2") || !strings.Contains(sec.Command, "$1 = '***', $2 = NULL") || !sec.Redacted {
		t.Errorf("secret: %q %v", sec.Command, sec.Redacted)
	}
	// The whole record stays within MaxStatementLen.
	many := make([]Param, 100)
	for i := range many {
		many[i] = Param{Name: "?", Value: []byte(strings.Repeat("x", MaxParamLen))}
	}
	if it := Execution("SELECT 1", many, MySQL, ParamsTruncated, ""); len(it.Command) > MaxStatementLen+len("…") || !it.Truncated {
		t.Errorf("many: %d bytes, truncated %v", len(it.Command), it.Truncated)
	}
}

func TestParseParamValues(t *testing.T) {
	for s, want := range map[string]ParamValues{"": ParamsTruncated, "truncated": ParamsTruncated, "off": ParamsOff} {
		if v, err := ParseParamValues(s); err != nil || v != want {
			t.Errorf("%q: %v %v", s, v, err)
		}
	}
	if _, err := ParseParamValues("full"); err == nil {
		t.Error("full accepted")
	}
}
