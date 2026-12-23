// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package datamask applies masking policies (ADR-0108,
// docs/features/DATA-MASKING.md): rules an organization writes so that
// the values of sensitive columns (card numbers, e-mail addresses, phone
// numbers…) reach some users masked in the SQL workbench. The control
// plane validates rules and hands those that apply to a connection over
// with its grant; the gateway masks the values before they leave it.
//
// A rule names columns by patterns, matched against the names of the
// columns a statement returns, regardless of case: * stands for any run
// of characters, ? for one. A column renamed or computed in a query
// (SELECT card AS x, substr(card, 1, 20)…) keeps no name to match: when
// the output lists of a query (its select lists, RETURNING and OUTPUT
// clauses) name more sensitive columns than its results return under
// their own name, every other column of its results is masked too.
// A statement that names a sensitive column and could keep or pass on
// its values elsewhere than in a result (INSERT … SELECT, CREATE … AS,
// SELECT … INTO, PREPARE, DECLARE CURSOR, EXEC…) is refused.
//
// A statement that reads a whole row as one value (SELECT t FROM t,
// row_to_json(t), ROW(t.*), t.*::text, JSON_OBJECT(*), FOR JSON, FOR
// XML…) is refused as well: the row carries its sensitive columns under
// no name the gateway could match. So is one that renames columns by
// position (FROM t AS s(a, b), WITH s(a, b) AS (SELECT * …)) (wholeRow).
//
// A statement that keeps values in a user or session variable (@x :=
// …, SELECT @x = …, INTO @x, SET @x = (SELECT …), set_config of a
// value) is refused too: a later SELECT @x would return them under no
// column's name (keeps).
//
// A statement that creates or changes stored code (a function, procedure,
// trigger, rule, event or package) is refused as well: its body is a
// literal the gateway does not read (storedCode).
//
// This is text inspection on top of the database's own privileges, not a
// replacement for them: a function already in the database can return
// what the gateway cannot name.
// Give masked users an account without the right to create objects or
// run code; the gateway reads a text, it does not know the schema.
package datamask

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Methods of a rule.
const (
	// MethodRedact replaces the value with Redacted, whatever its length.
	MethodRedact = "redact"
	// MethodPartial keeps the first KeepStart and last KeepEnd characters
	// and replaces each other one with *. A value too short to hide
	// anything is redacted.
	MethodPartial = "partial"
	// MethodEmail keeps the first character of the local part and the
	// domain: j***@example.com. A value that is not an address is
	// redacted.
	MethodEmail = "email"
	// MethodHash replaces the value with the first 16 hexadecimal digits
	// of its SHA-256 salted with the rule's ID: equal values stay equal
	// within the rule, so that rows can still be compared.
	MethodHash = "hash"
)

// Methods lists every method.
var Methods = []string{MethodEmail, MethodHash, MethodPartial, MethodRedact}

// Redacted is what MethodRedact shows.
const Redacted = "******"

// Limits, matching the API contract.
const (
	MaxPatterns     = 50
	MaxPatternBytes = 128
	MaxKeep         = 16
	MaxRules        = 1000
	MinPriority     = 1
	MaxPriority     = 1000
)

// Rule is a masking policy as the gateway receives it.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Version  int      `json:"version"`
	Priority int      `json:"priority"`
	Columns  []string `json:"columns"`
	Method   string   `json:"method"`
	// KeepStart and KeepEnd are the characters MethodPartial keeps.
	KeepStart int `json:"keep_start,omitempty"`
	KeepEnd   int `json:"keep_end,omitempty"`
	// MaskText is what a redacted value shows, Redacted when empty; its
	// first character fills what a partial or e-mail mask hides
	// (ADR-0160).
	MaskText string `json:"mask_text,omitempty"`
}

// MaxMaskText is the most bytes of a mask text.
const MaxMaskText = 32

// ValidMaskText reports whether t can be a rule's mask text: 1 to
// MaxMaskText bytes of valid UTF-8 without control characters.
func ValidMaskText(t string) bool {
	return t != "" && len(t) <= MaxMaskText && utf8.ValidString(t) &&
		!strings.ContainsFunc(t, func(r rune) bool { return unicode.IsControl(r) })
}

// redacted is what r shows instead of a whole value.
func (r *Rule) redacted() string {
	if r.MaskText == "" {
		return Redacted
	}
	return r.MaskText
}

// fill is the character r hides each character with.
func (r *Rule) fill() string {
	if r.MaskText == "" {
		return "*"
	}
	first, _ := utf8.DecodeRuneInString(r.MaskText)
	return string(first)
}

// ErrInvalid wraps every validation error.
var ErrInvalid = errors.New("invalid masking rule")

// Validate checks r's columns and method.
func (r Rule) Validate() error {
	if len(r.Columns) == 0 || len(r.Columns) > MaxPatterns {
		return fmt.Errorf("%w: 1 to %d column patterns", ErrInvalid, MaxPatterns)
	}
	for _, p := range r.Columns {
		if err := ValidatePattern(p); err != nil {
			return err
		}
	}
	if !slices.Contains(Methods, r.Method) {
		return fmt.Errorf("%w: unknown method %q", ErrInvalid, r.Method)
	}
	if r.KeepStart < 0 || r.KeepEnd < 0 || r.KeepStart > MaxKeep || r.KeepEnd > MaxKeep {
		return fmt.Errorf("%w: keep 0 to %d characters at each end", ErrInvalid, MaxKeep)
	}
	if r.Method == MethodPartial && r.KeepStart+r.KeepEnd == 0 {
		return fmt.Errorf("%w: a partial mask keeps at least one character", ErrInvalid)
	}
	if r.Method != MethodPartial && r.KeepStart+r.KeepEnd != 0 {
		return fmt.Errorf("%w: only a partial mask keeps characters", ErrInvalid)
	}
	if r.MaskText != "" && !ValidMaskText(r.MaskText) {
		return fmt.Errorf("%w: a mask text has 1 to %d bytes, no control character", ErrInvalid, MaxMaskText)
	}
	return nil
}

// ValidatePattern checks one column pattern: a name, * and ? allowed, not
// only wildcards.
func ValidatePattern(p string) error {
	switch {
	case p == "" || len(p) > MaxPatternBytes:
		return fmt.Errorf("%w: a column pattern has 1 to %d bytes", ErrInvalid, MaxPatternBytes)
	case !utf8.ValidString(p) || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return fmt.Errorf("%w: a column pattern has no control characters", ErrInvalid)
	case strings.Trim(p, "*?") == "":
		return fmt.Errorf("%w: the column pattern %q would mask every column", ErrInvalid, p)
	case p != strings.TrimSpace(p):
		return fmt.Errorf("%w: the column pattern %q starts or ends with a space", ErrInvalid, p)
	}
	return nil
}

// Set is a compiled, ordered list of rules. The zero value and nil mask
// nothing.
type Set struct{ rules []Rule }

// Compile checks and orders rules by priority, then name.
func Compile(rules []Rule) (*Set, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("%w: at most %d rules", ErrInvalid, MaxRules)
	}
	out := slices.Clone(rules)
	for i := range out {
		if err := out[i].Validate(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", out[i].Name, err)
		}
		cols := make([]string, len(out[i].Columns))
		for j, c := range out[i].Columns {
			cols[j] = strings.ToLower(c)
		}
		out[i].Columns = cols
	}
	slices.SortStableFunc(out, func(a, b Rule) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return &Set{rules: out}, nil
}

// Empty reports whether s masks nothing.
func (s *Set) Empty() bool { return s == nil || len(s.rules) == 0 }

// Rules are the rules of s, in order.
func (s *Set) Rules() []Rule {
	if s == nil {
		return nil
	}
	return s.rules
}

// Column returns the first rule that names column, or nil.
func (s *Set) Column(column string) *Rule {
	if s.Empty() {
		return nil
	}
	name := strings.ToLower(column)
	for i := range s.rules {
		for _, p := range s.rules[i].Columns {
			if glob(p, name) {
				return &s.rules[i]
			}
		}
	}
	return nil
}

// Plan says how the columns of a result of query are masked: for each
// column, the rule that masks it, or nil. query is the text that returned
// the result (a script of several statements is read as a whole); "" for
// a result the gateway built itself from named columns (an export).
func (s *Set) Plan(query string, k cmdpolicy.Kind, columns []string) []*Rule {
	out := make([]*Rule, len(columns))
	if s.Empty() {
		return out
	}
	named := 0
	for i, c := range columns {
		if out[i] = s.Column(c); out[i] != nil {
			named++
		}
	}
	if query == "" {
		return out
	}
	mentioned, first, loose := 0, (*Rule)(nil), false
	for _, rd := range cmdpolicy.Readings(query, k) {
		n, r, l := s.outputs(rd.Text, k)
		if n > mentioned || first == nil && r != nil {
			mentioned, first = n, r
		}
		loose = loose || l
	}
	if first != nil && (loose || mentioned > named) {
		// A sensitive column may reach the results under another name, or
		// in an expression: every column not already masked is.
		for i := range out {
			if out[i] == nil {
				out[i] = first
			}
		}
	}
	return out
}

// Refused returns the rule whose columns a statement of query names when
// that statement could keep or pass on their values elsewhere than in a
// result, or the first rule when a statement runs SQL text the gateway
// cannot read (EXEC of a string, sp_executesql, PREPARE, query_to_xml…)
// reads a whole row as one value or renames columns by position
// (wholeRow), or keeps values in a variable (keeps); nil when query may
// run.
func (s *Set) Refused(query string, k cmdpolicy.Kind) *Rule {
	if s.Empty() {
		return nil
	}
	for _, rd := range cmdpolicy.Readings(query, k) {
		units := rd.Statements
		if k == cmdpolicy.SQLServer {
			// T-SQL statements are cut at line breaks too, but the server
			// runs INSERT INTO t <line break> SELECT card_number … as one:
			// what lies between semicolons is judged whole as well
			// (PT3-GWENTERPRISE-01). More units only refuse more.
			units = append(slices.Clone(units), strings.Split(rd.Text, ";")...)
		}
		for _, st := range units {
			words := lex(st, k)
			if len(words) == 0 {
				continue
			}
			if dynamicSQL(words) || storedCode(words) || wholeRow(st, k) || keeps(st, words, k) {
				return &s.rules[0]
			}
			var hit *Rule
			for i, w := range words {
				if column(words, i) {
					if r := s.Column(w.text); r != nil {
						hit = r
						break
					}
				}
			}
			if hit != nil && !query1(words) {
				return hit
			}
		}
	}
	return nil
}

// Mask is v masked by r.
func (r *Rule) Mask(v string) string {
	switch r.Method {
	case MethodPartial:
		return r.partial(v, r.KeepStart, r.KeepEnd)
	case MethodEmail:
		local, domain, ok := strings.Cut(v, "@")
		if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
			return r.redacted()
		}
		first, _ := utf8.DecodeRuneInString(local)
		return string(first) + strings.Repeat(r.fill(), 3) + "@" + domain
	case MethodHash:
		sum := sha256.Sum256([]byte(r.ID + "\x00" + v))
		return fmt.Sprintf("%x", sum[:8])
	}
	return r.redacted()
}

// partial keeps start and end runes of v, at most a third of them each,
// and replaces the others with the fill character.
func (r *Rule) partial(v string, start, end int) string {
	runes := []rune(v)
	n := len(runes)
	if n < 3 {
		return r.redacted()
	}
	// Never show more than two thirds of a value.
	limit := n / 3
	start, end = min(start, limit), min(end, limit)
	if start+end == 0 {
		return strings.Repeat(r.fill(), n)
	}
	var b strings.Builder
	b.WriteString(string(runes[:start]))
	b.WriteString(strings.Repeat(r.fill(), n-start-end))
	b.WriteString(string(runes[n-end:]))
	return b.String()
}

// glob reports whether name matches p, both lower case: * any run, ? one
// character.
func glob(p, name string) bool {
	// Iterative matching with one backtrack point: linear enough for
	// names of at most a few hundred bytes.
	pr, nr := []rune(p), []rune(name)
	pi, ni, star, mark := 0, 0, -1, 0
	for ni < len(nr) {
		switch {
		case pi < len(pr) && (pr[pi] == '?' || pr[pi] == nr[ni]):
			pi++
			ni++
		case pi < len(pr) && pr[pi] == '*':
			star, mark = pi, ni
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			ni = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}
