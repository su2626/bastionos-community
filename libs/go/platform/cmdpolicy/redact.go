// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package cmdpolicy

import "regexp"

// shellWord is one shell argument: unquoted characters, backslash escapes
// and quoted parts, so that "two words" or -p'two words' is one value. An
// unclosed quote runs to the end of the line.
const shellWord = `(?:[^\s'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*"|'[^']*$|"[^"]*$)+`

// Secrets commonly written on a command line. A command that matches is
// stored with them replaced by "***" and marked redacted. This is a
// courtesy to the people who read the records, not a guarantee: the
// recording keeps what the terminal displayed.
var redactions = []struct {
	re   *regexp.Regexp
	with string
}{
	// NAME=value where the name says it is a secret.
	{regexp.MustCompile(`(?i)\b([a-z0-9_]*(?:pass|pwd|secret|token|api_?key|private_?key|credential)[a-z0-9_]*=)` + shellWord), "${1}***"},
	// --password value, --token=value...
	{regexp.MustCompile(`(?i)((?:^|\s)--?(?:password|passwd|pass|secret|token|api-?key|access-key|secret-key)(?:=|\s+))` + shellWord), "${1}***"},
	// mysql -psecret.
	{regexp.MustCompile(`(?i)(\b(?:mysql|mariadb|mysqldump|mysqladmin)\b[^|;&]*?\s-p)` + shellWord), "${1}***"},
	// sshpass -p secret.
	{regexp.MustCompile(`(?i)(\bsshpass\s+-p\s*)` + shellWord), "${1}***"},
	// curl with -u or --user: the whole user and password argument.
	{regexp.MustCompile(`(?i)(\bcurl\b[^|;&]*?\s(?:-u|--user)(?:\s+|=)?)` + shellWord), "${1}***"},
	// scheme://user:secret@host.
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)@`), "${1}***@"},
	// Authorization: Bearer secret.
	{regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)([^\s'"]+)`), "${1}***"},
}

// Redact replaces the secrets commonly written on a shell command line
// with "***" and reports whether it did.
func Redact(s string) (string, bool) {
	out := s
	for _, r := range redactions {
		out = r.re.ReplaceAllString(out, r.with)
	}
	return out, out != s
}
