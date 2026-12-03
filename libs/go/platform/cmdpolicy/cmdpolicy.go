// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package cmdpolicy evaluates command policies (EP-CMD-01, ADR-0034): rules
// an organization writes to refuse, flag or explicitly allow commands that
// users run through the gateways. The control plane validates rules and
// simulates them; the gateways evaluate them on each command, without a
// round trip, from the rules the control plane hands over with the grant
// of the connection.
//
// A rule matches a command when one of its patterns matches the whole
// command or one of its parts: the simple commands of a shell line (split
// at line breaks, ;, &, |, parentheses and command substitutions) or the
// statements of SQL text (split at ; outside literals and comments, read as
// the server's dialect reads them, comments removed).
// Whitespace is collapsed before matching. Rules are tried in order of
// priority (lowest first), then name; the first that matches decides.
//
// This is text inspection, not a sandbox: aliases, functions, scripts,
// variables, encodings and programs that read their own input run what
// they like. Host-side least privilege remains the reference.
package cmdpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Actions of a rule.
const (
	// ActionAllow lets the command run and stops the evaluation: an
	// exception placed before broader rules.
	ActionAllow = "allow"
	// ActionDeny refuses the command where the gateway can: it never
	// reaches the target.
	ActionDeny = "deny"
	// ActionAlert lets the command run and flags its record.
	ActionAlert = "alert"
	// ActionReview holds the command until a reviewer approves it
	// (ADR-0076): the SSH gateway asks the control plane and waits. A
	// gateway that cannot wait refuses it, as a deny.
	ActionReview = "review"
)

// Refuses reports whether a command decided by action never runs without
// more: denied, or waiting for a review the caller cannot hold.
func Refuses(action string) bool { return action == ActionDeny || action == ActionReview }

// Ways a pattern matches.
const (
	MatchExact    = "exact"    // a part equals the pattern
	MatchContains = "contains" // a part contains the pattern
	MatchRegex    = "regex"    // the regular expression (RE2) matches a part
)

// Limits, matching the API contract.
const (
	MaxPatterns     = 50
	MaxPatternBytes = 1024
	MaxRules        = 1000
	MinPriority     = 1
	MaxPriority     = 1000
)

// Kind is the language of a command.
type Kind int

// Kinds of commands.
const (
	Shell      Kind = iota // a shell command line (SSH)
	PostgreSQL             // SQL text read as PostgreSQL reads it
	MySQL                  // SQL text read as MySQL and MariaDB read it
	Redis                  // a Redis or Valkey command, as the gateway renders it (ADR-0060)
	MongoDB                // a MongoDB command, as the gateway renders it (ADR-0064)
	SQLServer              // T-SQL text read as SQL Server reads it (ADR-0065)
	Kubernetes             // a Kubernetes API request, as the gateway renders it (ADR-0072)
	Oracle                 // SQL and PL/SQL text read as Oracle Database reads it (ADR-0088)
)

// Rule is a command policy as the gateways receive it.
type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Priority int    `json:"priority"`
	Action   string `json:"action"`
	Match    string `json:"match"`
	// Patterns are tried in order; at least one.
	Patterns   []string `json:"patterns"`
	IgnoreCase bool     `json:"ignore_case"`
}

// ErrInvalid wraps every validation error.
var ErrInvalid = errors.New("invalid command policy")

// ValidateAction reports whether a is an action.
func ValidateAction(a string) bool {
	return a == ActionAllow || a == ActionDeny || a == ActionAlert || a == ActionReview
}

// ValidateMatch reports whether m is a way to match.
func ValidateMatch(m string) bool {
	return m == MatchExact || m == MatchContains || m == MatchRegex
}

// ValidatePattern checks one pattern of a rule matching with m.
func ValidatePattern(m, p string) error {
	switch {
	case strings.TrimSpace(p) == "":
		return fmt.Errorf("%w: empty pattern", ErrInvalid)
	case len(p) > MaxPatternBytes:
		return fmt.Errorf("%w: pattern longer than %d bytes", ErrInvalid, MaxPatternBytes)
	case !utf8.ValidString(p) || strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: pattern is not valid text", ErrInvalid)
	}
	if m == MatchRegex {
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%w: pattern %q: %s", ErrInvalid, p, err.Error())
		}
	}
	return nil
}

// Validate checks r's action, match and patterns.
func (r Rule) Validate() error {
	switch {
	case !ValidateAction(r.Action):
		return fmt.Errorf("%w: unknown action %q", ErrInvalid, r.Action)
	case !ValidateMatch(r.Match):
		return fmt.Errorf("%w: unknown match %q", ErrInvalid, r.Match)
	case len(r.Patterns) == 0 || len(r.Patterns) > MaxPatterns:
		return fmt.Errorf("%w: between 1 and %d patterns", ErrInvalid, MaxPatterns)
	case r.Priority < MinPriority || r.Priority > MaxPriority:
		return fmt.Errorf("%w: priority between %d and %d", ErrInvalid, MinPriority, MaxPriority)
	}
	for _, p := range r.Patterns {
		if err := ValidatePattern(r.Match, p); err != nil {
			return err
		}
	}
	return nil
}

type compiled struct {
	rule     Rule
	patterns []string // normalized (exact, contains)
	res      []*regexp.Regexp
}

// Set is a compiled, ordered list of rules. The zero value and nil match
// nothing.
type Set struct {
	rules []compiled
}

// Compile checks and orders rules by priority; rules of the same priority
// keep the order given.
func Compile(rules []Rule) (*Set, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("%w: more than %d rules", ErrInvalid, MaxRules)
	}
	s := &Set{rules: make([]compiled, 0, len(rules))}
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		c := compiled{rule: r}
		for _, p := range r.Patterns {
			if r.Match == MatchRegex {
				expr := p
				if r.IgnoreCase {
					expr = "(?i)" + p
				}
				re, err := regexp.Compile(expr)
				if err != nil {
					return nil, fmt.Errorf("%w: pattern %q: %s", ErrInvalid, p, err.Error())
				}
				c.res = append(c.res, re)
				continue
			}
			n := normalize(p)
			if r.IgnoreCase {
				n = strings.ToLower(n)
			}
			c.patterns = append(c.patterns, n)
		}
		s.rules = append(s.rules, c)
	}
	// Ties keep the order given: the control plane lists, selects and
	// simulates policies in one order (priority, then name regardless of
	// case, then ID) and hands them over in it. Sorting names again here
	// with another comparison could let another rule decide.
	slices.SortStableFunc(s.rules, func(a, b compiled) int {
		return a.rule.Priority - b.rule.Priority
	})
	return s, nil
}

// Empty reports whether s has no rule.
func (s *Set) Empty() bool {
	return s == nil || len(s.rules) == 0
}

// Denies reports whether a rule of s refuses commands, or holds them for
// a review: a channel whose commands the gateway cannot see is refused.
func (s *Set) Denies() bool {
	if s == nil {
		return false
	}
	for _, c := range s.rules {
		if Refuses(c.rule.Action) {
			return true
		}
	}
	return false
}

// Verdict is what a rule says about a command.
type Verdict struct {
	Rule Rule
	// Pattern is the rule's pattern that matched, as written.
	Pattern string
}

// Action is the verdict's action; "" when no rule matched.
func (v *Verdict) Action() string {
	if v == nil {
		return ""
	}
	return v.Rule.Action
}

// Check returns the verdict of the first rule that matches command, or
// nil when none does.
func (s *Set) Check(command string, k Kind) *Verdict {
	if s.Empty() {
		return nil
	}
	parts := Parts(command, k)
	for i := range s.rules {
		if p, ok := s.rules[i].match(parts); ok {
			return &Verdict{Rule: s.rules[i].rule, Pattern: p}
		}
	}
	return nil
}

// All returns the verdict of every rule that matches command, in order:
// the first decides. Simulation shows the others.
func (s *Set) All(command string, k Kind) []Verdict {
	if s.Empty() {
		return nil
	}
	parts := Parts(command, k)
	var out []Verdict
	for i := range s.rules {
		if p, ok := s.rules[i].match(parts); ok {
			out = append(out, Verdict{Rule: s.rules[i].rule, Pattern: p})
		}
	}
	return out
}

func (c *compiled) match(parts []string) (string, bool) {
	for _, part := range parts {
		if c.rule.Match == MatchRegex {
			for i, re := range c.res {
				if re.MatchString(part) {
					return c.rule.Patterns[i], true
				}
			}
			continue
		}
		text := part
		if c.rule.IgnoreCase {
			text = strings.ToLower(part)
		}
		for i, p := range c.patterns {
			if (c.rule.Match == MatchExact && text == p) || (c.rule.Match == MatchContains && strings.Contains(text, p)) {
				return c.rule.Patterns[i], true
			}
		}
	}
	return "", false
}

// normalize collapses runs of whitespace to one space and trims the ends.
func normalize(s string) string {
	return strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
}

// Parts returns what rules are matched against: the whole command as
// written, then its parts, normalized, without duplicates or empty ones.
// Every part is kept, however many: a part left out would run unchecked.
// Their total size is a small multiple of the command's, so evaluation
// stays linear in the command.
// For SQL, the whole text without its comments comes second. T-SQL needs
// no ; between statements: its text is also cut at line breaks, so that a
// statement that starts a line is a part of its own. A Redis
// command is one command, and so is a MongoDB command: neither has
// another part. A Kubernetes request is one too, with the parts of the
// shell command of an exec after " -- ".
func Parts(command string, k Kind) []string {
	out := make([]string, 0, 8)
	seen := map[string]bool{}
	add := func(s string) {
		s = normalize(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(command)
	if k == Redis || k == MongoDB {
		return out
	}
	if k == Kubernetes {
		// The command of an exec or attach, after " -- ", is also a shell
		// command line.
		if _, cmd, ok := strings.Cut(command, " -- "); ok {
			for _, p := range splitShell(cmd) {
				add(p)
				add(unwrap(p))
				// kubectl exec -- sh -c '...': the script's commands too.
				if script, ok := shellScript(unwrap(p)); ok {
					for _, q := range splitShell(script) {
						add(q)
						add(unwrap(q))
					}
				}
			}
		}
		return out
	}
	if k == Shell {
		for _, p := range splitShell(command) {
			add(p)
			add(unwrap(p))
		}
		return out
	}
	stripped, statements := scanSQL(command, k)
	add(stripped)
	for _, p := range statements {
		add(p)
	}
	return out
}

// splitShell cuts a shell line into simple commands: at line breaks, ;,
// &, |, parentheses, braces that open or close a group, backquotes and
// $( outside single quotes. Inside double quotes only command
// substitutions cut. A backslash escapes the next character outside
// single quotes.
func splitShell(s string) []string {
	var parts []string
	var b strings.Builder
	cut := func() {
		parts = append(parts, b.String())
		b.Reset()
	}
	single, double := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case single:
			if c == '\'' {
				single = false
			}
			b.WriteByte(c)
		case c == '\\' && i+1 < len(s):
			b.WriteByte(c)
			b.WriteByte(s[i+1])
			i++
		case c == '`':
			cut()
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			cut()
			i++
		case double:
			switch c {
			case '"':
				double = false
				b.WriteByte(c)
			case ')':
				cut()
			default:
				b.WriteByte(c)
			}
		case c == '\'':
			single = true
			b.WriteByte(c)
		case c == '"':
			double = true
			b.WriteByte(c)
		case c == '\n', c == '\r', c == ';', c == '&', c == '|', c == '(', c == ')':
			cut()
		case (c == '{' || c == '}') && wordAlone(s, i):
			cut()
		default:
			b.WriteByte(c)
		}
	}
	cut()
	return parts
}

// Programs that run the rest of their arguments as a command, and the
// options of theirs that take a value.
var wrappers = map[string]map[string]bool{
	"sudo":    {"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-r": true, "-t": true, "-D": true, "-U": true},
	"doas":    {"-u": true, "-C": true},
	"env":     {"-u": true, "-C": true, "-S": true},
	"nohup":   {},
	"time":    {"-f": true, "-o": true},
	"nice":    {"-n": true},
	"ionice":  {"-c": true, "-n": true, "-p": true},
	"exec":    {"-a": true},
	"command": {},
	"builtin": {},
	"stdbuf":  {"-i": true, "-o": true, "-e": true},
	"timeout": {"-s": true, "-k": true},
	"xargs":   {"-I": true, "-n": true, "-P": true, "-d": true, "-L": true, "-s": true, "-E": true, "-a": true},
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// shellScript returns the script of a shell run with -c: sh -c 'a; b'
// is a; b.
func shellScript(s string) (string, bool) {
	name, rest, _ := strings.Cut(strings.TrimSpace(s), " ")
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	switch name {
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "busybox":
	default:
		return "", false
	}
	rest = strings.TrimSpace(rest)
	if name == "busybox" {
		var ok bool
		if rest, ok = strings.CutPrefix(rest, "sh "); !ok {
			return "", false
		}
		rest = strings.TrimSpace(rest)
	}
	rest, ok := strings.CutPrefix(rest, "-c ")
	if !ok {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	if len(rest) >= 2 && (rest[0] == '\'' || rest[0] == '"') && rest[len(rest)-1] == rest[0] {
		rest = rest[1 : len(rest)-1]
	}
	return rest, rest != ""
}

// unwrap returns a simple command without what usually precedes the
// program it runs: variable assignments, programs that run their
// arguments (sudo, env, nohup, time, nice, timeout, xargs…) with their
// options, and the program's directory and leading backslash
// (/usr/bin/rm and \rm become rm). sudo -u app reboot is matched as
// reboot. It is a reading aid for patterns, not a shell parser.
func unwrap(s string) string {
	words := strings.Fields(s)
	for len(words) > 0 {
		w := words[0]
		if assignment.MatchString(w) {
			words = words[1:]
			continue
		}
		name := w
		if i := strings.LastIndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		}
		opts, ok := wrappers[strings.TrimPrefix(name, "\\")]
		if !ok {
			break
		}
		words = words[1:]
		for len(words) > 0 && strings.HasPrefix(words[0], "-") {
			opt := words[0]
			words = words[1:]
			if opt == "--" {
				break
			}
			if opts[opt] && len(words) > 0 {
				words = words[1:]
			}
		}
		if name == "timeout" && len(words) > 0 {
			words = words[1:] // the duration
		}
	}
	if len(words) == 0 {
		return ""
	}
	first := strings.TrimPrefix(words[0], "\\")
	if i := strings.LastIndexByte(first, '/'); i >= 0 && i < len(first)-1 {
		first = first[i+1:]
	}
	words[0] = first
	return strings.Join(words, " ")
}

// wordAlone reports whether the byte at i stands alone as a word: a brace
// that opens or closes a group, not one of ${var} or a{b,c}.
func wordAlone(s string, i int) bool {
	sep := func(c byte) bool { return c == ' ' || c == '\t' || c == ';' || c == '\n' }
	return (i == 0 || sep(s[i-1])) && (i+1 == len(s) || sep(s[i+1]))
}

// scanSQL reads SQL text as dialect k reads it and returns it without its
// comments, and its statements (split at ; outside literals, quoted names
// and comments), comments removed.
//
// PostgreSQL: '...' without backslash escapes, E'...' with them, "..."
// names, $tag$...$tag$, -- and /* */ comments. MySQL and MariaDB: '...'
// and "..." with backslash escapes, `...` names, # and -- comments (--
// followed by a space or a control character), /* */ comments, and
// executable comments /*! ... */ whose content the server runs and which
// are kept.
//
// SQL Server: '...' (N'...' alike) and "..." with doubled quotes, no
// backslash escapes, [...] names with ]] for ], -- comments, and /* */
// comments, which nest. Statements are also cut at line breaks.
//
// Oracle: '...' (N'...' alike) with doubled quotes, no backslash
// escapes, alternative quoting q'X...X' (nq'X...X' alike) whose closing
// delimiter is X, or ], }, ) and > for [, {, ( and <, "..." names, --
// and /* */ comments, which do not nest. A line holding only / ends a
// block for SQL*Plus and cuts statements too.
//
// Where the gateway's reading and the server's could differ, the whole
// text as written is matched too (Parts).
func scanSQL(s string, k Kind) (string, []string) { return scan(s, k, scanOptions{}) }

// scanOptions change how scan reads SQL text.
type scanOptions struct {
	// blank replaces every string literal by '': what is left are the
	// names and keywords the server reads (ADR-0108).
	blank bool
	// noBackslash reads MySQL's literals without backslash escapes, as
	// the server does under NO_BACKSLASH_ESCAPES.
	noBackslash bool
}

// Readings is SQL text of dialect k as the server may read it, comments
// removed and every string literal emptied: quoted names are kept
// with their quotes. Where the server's reading depends on a setting of
// the session (MySQL's NO_BACKSLASH_ESCAPES), there is one reading for
// each; a caller that must not miss a name looks at every one.
// Each reading comes with its statements, split at ; (and line breaks
// for T-SQL) as Parts does.
func Readings(command string, k Kind) []Reading {
	if k == Shell || k == Redis || k == MongoDB || k == Kubernetes {
		return []Reading{{Text: command, Statements: []string{command}}}
	}
	opts := []scanOptions{{blank: true}}
	if k == MySQL {
		opts = append(opts, scanOptions{blank: true, noBackslash: true})
	}
	out := make([]Reading, 0, len(opts))
	for _, o := range opts {
		text, statements := scan(command, k, o)
		out = append(out, Reading{Text: text, Statements: statements})
	}
	return out
}

// Reading is one reading of SQL text (Readings).
type Reading struct {
	Text       string
	Statements []string
}

func scan(s string, k Kind, o scanOptions) (string, []string) {
	var all, cur strings.Builder
	var statements []string
	emit := func(t string) {
		all.WriteString(t)
		cur.WriteString(t)
	}
	literal := func(t string) {
		if o.blank {
			t = "''"
		}
		emit(t)
	}
	for i := 0; i < len(s); {
		c := s[i]
		rest := s[i:]
		switch {
		case c == ';' || (k == SQLServer && (c == '\n' || c == '\r')):
			statements = append(statements, cur.String())
			cur.Reset()
			all.WriteByte(c)
			i++
		case k == Oracle && (c == 'q' || c == 'Q') && strings.HasPrefix(rest[1:], "'") && len(rest) > 2 && oracleQuoteStart(s, i):
			n := oracleQuoted(s, i)
			literal(s[i:n])
			i = n
		case k == Oracle && c == '/' && slashLine(s, i):
			statements = append(statements, cur.String())
			cur.Reset()
			all.WriteByte(c)
			i++
		case k == SQLServer && c == '[':
			n := closeBracket(s, i+1)
			emit(s[i:n])
			i = n
		case k == SQLServer && strings.HasPrefix(rest, "/*"):
			emit(" ")
			i += nestedComment(rest)
		case c == '\'' || c == '"' || (c == '`' && k == MySQL):
			n := quoted(s, i+1, c, k == MySQL && c != '`' && !o.noBackslash)
			if c == '\'' {
				literal(s[i:n])
			} else {
				// A name; for MySQL "..." is a literal unless ANSI_QUOTES:
				// kept as a name, what it holds is only ever read as more.
				emit(s[i:n])
			}
			i = n
		case k == PostgreSQL && (c == 'E' || c == 'e') && strings.HasPrefix(rest[1:], "'") && (i == 0 || !identByte(s[i-1])):
			n := quoted(s, i+2, '\'', true)
			literal(s[i:n])
			i = n
		case k == PostgreSQL && c == '$' && (i == 0 || !identByte(s[i-1])):
			tag := dollarTag.FindString(rest)
			if tag == "" {
				emit(s[i : i+1])
				i++
				continue
			}
			n := len(rest)
			if end := strings.Index(rest[len(tag):], tag); end >= 0 {
				n = len(tag) + end + len(tag)
			}
			literal(rest[:n])
			i += n
		case strings.HasPrefix(rest, "--") && (k != MySQL || len(rest) == 2 || rest[2] <= ' '), k == MySQL && c == '#':
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			emit(" ")
			i += end
		case k == MySQL && (strings.HasPrefix(rest, "/*!") || strings.HasPrefix(rest, "/*M!")):
			j := 3
			if rest[2] == 'M' {
				j = 4
			}
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			// The content is SQL the server runs: read it as such, with
			// its own literals and statements.
			end := strings.Index(rest[j:], "*/")
			if end < 0 {
				end = len(rest) - j
			}
			inner, innerStatements := scan(rest[j:j+end], k, o)
			if len(innerStatements) > 1 {
				cur.WriteString(" " + innerStatements[0])
				statements = append(statements, cur.String())
				statements = append(statements, innerStatements[1:len(innerStatements)-1]...)
				cur.Reset()
				cur.WriteString(innerStatements[len(innerStatements)-1] + " ")
				all.WriteString(" " + inner + " ")
			} else {
				emit(" " + inner + " ")
			}
			i += min(j+end+2, len(rest))
		case strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			n := len(rest)
			if end >= 0 {
				n = 2 + end + 2
			}
			emit(" ")
			i += n
		default:
			emit(s[i : i+1])
			i++
		}
	}
	statements = append(statements, cur.String())
	return all.String(), statements
}

// oracleQuoteStart reports whether the q at i starts an alternative
// quote: at the start of a word, or after an N that starts one.
func oracleQuoteStart(s string, i int) bool {
	if i == 0 || !identByte(s[i-1]) {
		return true
	}
	return (s[i-1] == 'n' || s[i-1] == 'N') && (i == 1 || !identByte(s[i-2]))
}

// oracleQuoted returns the end of Oracle's q'X...X' read from the q at i.
// An unclosed one runs to the end.
func oracleQuoted(s string, i int) int {
	open := s[i+2]
	end := open
	switch open {
	case '[':
		end = ']'
	case '{':
		end = '}'
	case '(':
		end = ')'
	case '<':
		end = '>'
	}
	if j := strings.Index(s[i+3:], string(end)+"'"); j >= 0 {
		return i + 3 + j + 2
	}
	return len(s)
}

// slashLine reports whether the / at i is alone on its line, spaces
// aside: SQL*Plus's end of a block.
func slashLine(s string, i int) bool {
	blank := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' }
	for j := i - 1; j >= 0 && s[j] != '\n'; j-- {
		if !blank(s[j]) {
			return false
		}
	}
	for j := i + 1; j < len(s) && s[j] != '\n'; j++ {
		if !blank(s[j]) {
			return false
		}
	}
	return true
}

// closeBracket returns the end of a T-SQL [name] read from i, just after
// its [: ]] stands for ]. An unclosed one runs to the end.
func closeBracket(s string, i int) int {
	for i < len(s) {
		if s[i] == ']' {
			if i+1 < len(s) && s[i+1] == ']' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return len(s)
}

// nestedComment returns the length of the T-SQL comment that starts s
// with /*: comments nest. An unclosed one runs to the end.
func nestedComment(s string) int {
	depth := 0
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(s[i:], "*/"):
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return len(s)
}

var dollarTag = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$`)

func identByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// quoted returns the end of a literal or quoted name opened with q, read
// from i just after the opening quote: doubled quotes, and backslash
// escapes when backslash is set. An unclosed one runs to the end.
func quoted(s string, i int, q byte, backslash bool) int {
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
