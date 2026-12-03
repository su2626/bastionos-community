// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Param is one parameter value of an execution of a prepared statement.
type Param struct {
	// Name is how the statement refers to it: $1, ?1, @id...
	Name string
	Null bool
	// Binary is a value in the protocol's binary format, recorded in
	// hexadecimal unless Text renders it.
	Binary bool
	Value  []byte
	// Text, when set, is the value as the record shows it (a number the
	// gateway decoded, for example), instead of Value.
	Text string
}

// MaxParamLen is the most of each parameter value an execution records.
const MaxParamLen = 256

// ParamValues says whether the records of executions show the values of
// their parameters.
type ParamValues int

const (
	// ParamsTruncated records each value up to MaxParamLen bytes (the
	// default).
	ParamsTruncated ParamValues = iota
	// ParamsOff records how many parameters an execution had, not their
	// values.
	ParamsOff
)

// ParseParamValues reads BASTION_DB_RECORD_PARAMETERS: "truncated" (or
// empty) or "off".
func ParseParamValues(s string) (ParamValues, error) {
	switch s {
	case "", "truncated":
		return ParamsTruncated, nil
	case "off":
		return ParamsOff, nil
	}
	return 0, fmt.Errorf("must be truncated or off, not %q", s)
}

// Execution returns the record of one execution of the prepared statement
// q with params: the statement, then a comment line with the parameters.
// The values of a statement that names a credential (PASSWORD,
// IDENTIFIED BY, SECRET...) are recorded as "***", since a parameter is
// how a client passes one. note, when set, replaces the parameters (an
// execution too large to read them, for example).
func Execution(q string, params []Param, d Dialect, values ParamValues, note string) CommandItem {
	return execution(q, params, d, values, note, false)
}

// ExecutionMasked is Execution with every value recorded as "***": for an
// execution whose statement the gateway cannot be sure of, when one of the
// statements it may be names a credential, or none is known.
func ExecutionMasked(q string, params []Param, d Dialect, values ParamValues, note string) CommandItem {
	return execution(q, params, d, values, note, true)
}

// NamesCredential reports whether statement q names a credential, so that
// the values of its executions are masked.
func NamesCredential(q string) bool { return passwordKeyword.MatchString(q) }

func execution(q string, params []Param, d Dialect, values ParamValues, note string, masked bool) CommandItem {
	item := Statement(q, d)
	secret := masked || passwordKeyword.MatchString(q)
	var b strings.Builder
	b.WriteString(item.Command)
	switch {
	case note != "":
		b.WriteString("\n-- parameters: " + note)
	case len(params) == 0:
	case values == ParamsOff:
		fmt.Fprintf(&b, "\n-- parameters: %d, values not recorded", len(params))
	default:
		b.WriteString("\n-- parameters: ")
		for i, p := range params {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(p.Name + " = ")
			v, cut := paramText(p, secret)
			b.WriteString(v)
			item.Truncated = item.Truncated || cut
		}
	}
	cmd, cut := Clip(b.String())
	item.Command = cmd
	item.Truncated = item.Truncated || cut
	item.Redacted = item.Redacted || (secret && len(params) > 0 && values != ParamsOff && note == "")
	return item
}

// paramText renders one value, clipped to MaxParamLen.
func paramText(p Param, secret bool) (string, bool) {
	switch {
	case p.Null:
		return "NULL", false
	case secret:
		return "'***'", false
	case p.Text != "":
		s, cut := clipUTF8(p.Text, MaxParamLen)
		return s, cut
	case p.Binary:
		v, cut := p.Value, false
		if len(v) > MaxParamLen/2 {
			v, cut = v[:MaxParamLen/2], true
		}
		s := "'\\x" + hex.EncodeToString(v)
		if cut {
			s += "…"
		}
		return s + "'", cut
	}
	s, cut := clipUTF8(strings.ToValidUTF8(string(p.Value), "�"), MaxParamLen)
	s = "'" + strings.ReplaceAll(s, "'", "''")
	if cut {
		s += "…"
	}
	return s + "'", cut
}

// clipUTF8 cuts s to at most n bytes on a character boundary.
func clipUTF8(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}
