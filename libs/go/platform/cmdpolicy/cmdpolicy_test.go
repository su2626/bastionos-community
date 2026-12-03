// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package cmdpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func rule(id string, prio int, action, match string, patterns ...string) Rule {
	return Rule{ID: id, Name: id, Version: 1, Priority: prio, Action: action, Match: match, Patterns: patterns, IgnoreCase: true}
}

func TestValidate(t *testing.T) {
	ok := rule("a", 10, ActionDeny, MatchRegex, `^rm\s+-rf\s+/`)
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Rule{
		rule("a", 10, "block", MatchExact, "x"),
		rule("a", 10, ActionDeny, "glob", "x"),
		rule("a", 10, ActionDeny, MatchExact),
		rule("a", 0, ActionDeny, MatchExact, "x"),
		rule("a", 1001, ActionDeny, MatchExact, "x"),
		rule("a", 10, ActionDeny, MatchExact, "  "),
		rule("a", 10, ActionDeny, MatchRegex, "(unclosed"),
		rule("a", 10, ActionDeny, MatchRegex, `a{2000}`),
		rule("a", 10, ActionDeny, MatchContains, strings.Repeat("x", MaxPatternBytes+1)),
		rule("a", 10, ActionDeny, MatchContains, "a\x00b"),
		rule("a", 10, ActionDeny, MatchContains, "\xff"),
	}
	for _, r := range bad {
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("Validate(%+v) = %v, want ErrInvalid", r, err)
		}
		if _, err := Compile([]Rule{r}); !errors.Is(err, ErrInvalid) {
			t.Errorf("Compile(%+v) = %v, want ErrInvalid", r, err)
		}
	}
	many := make([]string, MaxPatterns+1)
	for i := range many {
		many[i] = "x"
	}
	if err := rule("a", 10, ActionDeny, MatchExact, many...).Validate(); err == nil {
		t.Error("too many patterns accepted")
	}
}

func TestOrderAndFirstMatch(t *testing.T) {
	s, err := Compile([]Rule{
		rule("deny-rm", 50, ActionDeny, MatchContains, "rm -rf"),
		rule("allow-tmp", 10, ActionAllow, MatchRegex, `^rm -rf /tmp/[a-z]+$`),
		rule("alert-sudo", 20, ActionAlert, MatchRegex, `^sudo\b`),
		rule("z-same-priority", 50, ActionAlert, MatchContains, "rm"),
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		cmd, rule string
	}{
		{"ls -l", ""},
		{"rm -rf /tmp/build", "allow-tmp"},
		{"rm   -rf   /var", "deny-rm"},
		{"sudo rm -rf /var", "alert-sudo"},
		{"RM -RF /", "deny-rm"},
		{"rm file", "z-same-priority"},
	}
	for _, c := range cases {
		v := s.Check(c.cmd, Shell)
		got := ""
		if v != nil {
			got = v.Rule.ID
		}
		if got != c.rule {
			t.Errorf("Check(%q) = %q, want %q", c.cmd, got, c.rule)
		}
	}
	all := s.All("sudo rm -rf /var", Shell)
	var ids []string
	for _, v := range all {
		ids = append(ids, v.Rule.ID)
	}
	if !slices.Equal(ids, []string{"alert-sudo", "deny-rm", "z-same-priority"}) {
		t.Errorf("All = %v", ids)
	}
	if !s.Denies() {
		t.Error("Denies() = false")
	}
	// Same priority: the order given decides, whatever the case of the
	// names (the control plane sorts them).
	tie, err := Compile([]Rule{
		{ID: "a", Name: "a deny", Version: 1, Priority: 5, Action: ActionDeny, Match: MatchExact, Patterns: []string{"reboot"}},
		{ID: "z", Name: "Z allow", Version: 1, Priority: 5, Action: ActionAllow, Match: MatchExact, Patterns: []string{"reboot"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := tie.Check("reboot", Shell); v.Action() != ActionDeny {
		t.Errorf("tie: %v", v)
	}
	var empty *Set
	if empty.Check("rm -rf /", Shell) != nil || !empty.Empty() || empty.Denies() || empty.All("x", Shell) != nil {
		t.Error("a nil set matched")
	}
}

func TestCaseSensitivity(t *testing.T) {
	r := rule("x", 1, ActionDeny, MatchExact, "Reboot")
	r.IgnoreCase = false
	s, _ := Compile([]Rule{r})
	if s.Check("reboot", Shell) != nil || s.Check("Reboot", Shell) == nil {
		t.Error("case-sensitive exact match")
	}
	r.Match, r.Patterns = MatchRegex, []string{"^Reboot$"}
	s, _ = Compile([]Rule{r})
	if s.Check("reboot", Shell) != nil || s.Check("Reboot", Shell) == nil {
		t.Error("case-sensitive regex")
	}
}

// TestShellParts checks that a forbidden command is found inside the
// usual ways of chaining and nesting commands on one line.
func TestShellParts(t *testing.T) {
	s, _ := Compile([]Rule{rule("reboot", 1, ActionDeny, MatchExact, "reboot")})
	caught := []string{
		"reboot",
		"  reboot  ",
		"ls; reboot",
		"ls && reboot",
		"false || reboot",
		"ls | reboot",
		"sleep 1 & reboot",
		"(reboot)",
		"{ reboot; }",
		"echo $(reboot)",
		"echo `reboot`",
		`echo "$(reboot)"`,
		"ls\nreboot",
		"ls\r\nreboot",
	}
	for _, c := range caught {
		if s.Check(c, Shell) == nil {
			t.Errorf("exact %q not found in %q", "reboot", c)
		}
	}
	notParts := []string{
		"echo 'ls; reboot'", // quoted: an argument, not a command
		"echo reboot",
		"rebooted",
		"echo ${reboot}",
	}
	for _, c := range notParts {
		if s.Check(c, Shell) != nil {
			t.Errorf("exact %q found in %q", "reboot", c)
		}
	}
}

// TestUnwrap checks that what usually precedes a program is read past.
func TestUnwrap(t *testing.T) {
	s, _ := Compile([]Rule{
		rule("rm", 1, ActionDeny, MatchRegex, `^rm\s+-rf\s+/`),
		rule("reboot", 2, ActionDeny, MatchExact, "reboot"),
	})
	caught := []string{
		"/bin/rm -rf /",
		`\rm -rf /`,
		"sudo rm -rf /",
		"sudo -u root -i rm -rf /",
		"sudo -- rm -rf /",
		"LANG=C rm -rf /",
		"env -i PATH=/bin rm -rf /",
		"nohup nice -n 10 rm -rf / &",
		"timeout -s KILL 5 rm -rf /",
		"echo / | xargs -I{} rm -rf {} ; rm -rf /",
		"sudo reboot",
		"/usr/sbin/reboot",
		"time reboot",
		"command reboot",
		"exec reboot",
		"doas reboot",
	}
	for _, c := range caught {
		if s.Check(c, Shell) == nil {
			t.Errorf("%q not caught", c)
		}
	}
	for _, c := range []string{"echo sudo reboot", "sudo", "env", "man reboot"} {
		if v := s.Check(c, Shell); v != nil {
			t.Errorf("%q matched %s", c, v.Rule.ID)
		}
	}
}

// TestKnownBypasses documents what text inspection cannot see (ADR-0034):
// each of these runs the forbidden command without its text. They must
// stay listed in the documentation; host-side least privilege is the
// control for them.
func TestKnownBypasses(t *testing.T) {
	s, _ := Compile([]Rule{rule("rm", 1, ActionDeny, MatchRegex, `^rm\s+-rf\s+/`)})
	bypasses := []string{
		`r\m -rf /`,                          // escaped letter
		`"rm" -rf /`,                         // quoted command name
		"x=rm; $x -rf /",                     // variable
		"echo cm0gLXJmIC8= | base64 -d | sh", // encoded
		"sh -c 'rm -rf /'",                   // a shell given the command as an argument
		"rm -r -f /",                         // the same options written another way
		"find / -delete",                     // another program doing the same
	}
	for _, c := range bypasses {
		if s.Check(c, Shell) != nil {
			t.Errorf("%q is now caught: move it out of the known bypasses", c)
		}
	}
	// Unanchored contains and regex see more, at the price of false
	// positives (echo "rm -rf /" is refused too).
	loose, _ := Compile([]Rule{rule("rm", 1, ActionDeny, MatchRegex, `\brm\s+-rf\s+/`)})
	for _, c := range []string{"sh -c 'rm -rf /'", "echo 'rm -rf /'"} {
		if loose.Check(c, Shell) == nil {
			t.Errorf("unanchored regex missed %q", c)
		}
	}
}

func TestSQLParts(t *testing.T) {
	s, _ := Compile([]Rule{
		rule("drop", 1, ActionDeny, MatchRegex, `^drop\s+table\b`),
		rule("trunc", 2, ActionDeny, MatchExact, "truncate audit"),
	})
	both := []string{
		"DROP TABLE t",
		"select 1; drop table t",
		"select 1;\n  DROP   TABLE t;",
		"/* hello */ drop table t",
		"-- comment\ndrop table t",
		"select 1; truncate audit;",
		"select 1; truncate /* x */ audit",
	}
	for _, k := range []Kind{PostgreSQL, MySQL} {
		for _, q := range both {
			if s.Check(q, k) == nil {
				t.Errorf("Check(%q, %d) found nothing", q, k)
			}
		}
		for _, q := range []string{"select 'x; drop table t'", `select "drop table t"`, "select 1"} {
			if s.Check(q, k) != nil {
				t.Errorf("Check(%q, %d) matched a literal", q, k)
			}
		}
	}
	mysql := []string{
		"select 1 # comment\n; drop table t",
		"/*!50000 drop table t */",
		"select 1; /*!drop table t*/",
		`select 'a\'; drop table t'; drop table t`,
	}
	for _, q := range mysql {
		if s.Check(q, MySQL) == nil {
			t.Errorf("Check(%q, MySQL) found nothing", q)
		}
	}
	pg := []string{
		// A backslash does not escape in PostgreSQL's '...'.
		`select 'a\'; drop table t`,
		"select $$x; y$$; drop table t",
		// # is an operator in PostgreSQL, not a comment.
		"select 1 # 2; drop table t",
	}
	for _, q := range pg {
		if s.Check(q, PostgreSQL) == nil {
			t.Errorf("Check(%q, PostgreSQL) found nothing", q)
		}
	}
	// MySQL's -- needs a space: 1--1 is arithmetic.
	if p := Parts("select 1--1; drop table t", MySQL); !slices.Contains(p, "drop table t") {
		t.Errorf("Parts = %q", p)
	}
	if s.Check("select $$; drop table t$$", PostgreSQL) != nil {
		t.Error("a dollar-quoted literal was read as a statement")
	}
}

// TestRegexIsLinear checks that a pattern known to make backtracking
// engines explode matches in linear time (RE2).
func TestRegexIsLinear(t *testing.T) {
	s, err := Compile([]Rule{rule("redos", 1, ActionDeny, MatchRegex, `^(a+)+$`, `(x+x+)+y`)})
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Repeat("a", 4000) + "!"
	start := time.Now()
	for range 10 {
		s.Check(input+" "+strings.Repeat("x", 4000), Shell)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("10 checks took %s", d)
	}
}

func TestEveryPartIsChecked(t *testing.T) {
	s, err := Compile([]Rule{rule("no-reboot", 1, ActionDeny, MatchExact, "reboot")})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&b, "echo %d; ", i)
	}
	line := b.String() + "reboot"
	if v := s.Check(line, Shell); v.Action() != ActionDeny {
		t.Errorf("a command after 5,000 others: %v", v)
	}
	sql := strings.Repeat("select 1;", 5000) + "shutdown"
	q, err := Compile([]Rule{rule("no-shutdown", 1, ActionDeny, MatchExact, "shutdown")})
	if err != nil {
		t.Fatal(err)
	}
	if v := q.Check(sql, MySQL); v.Action() != ActionDeny {
		t.Errorf("a statement after 5,000 others: %v", v)
	}
	start := time.Now()
	s.Check(strings.Repeat("a;", 100000), Shell)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("100,000 parts took %s", d)
	}
}

// TestRedisParts checks that a Redis command is matched as a whole: its
// arguments are data, never other commands (ADR-0060).
func TestRedisParts(t *testing.T) {
	got := Parts(`SET k "a; FLUSHALL"  x`, Redis)
	if len(got) != 1 || got[0] != `SET k "a; FLUSHALL" x` {
		t.Fatalf("parts: %q", got)
	}
	set, err := Compile([]Rule{{ID: "r", Name: "no flush", Version: 1, Priority: 1, Action: ActionDeny, Match: MatchRegex, Patterns: []string{`^FLUSH(ALL|DB)\b`}}})
	if err != nil {
		t.Fatal(err)
	}
	if set.Check(`SET k "a; FLUSHALL"`, Redis) != nil || set.Check("FLUSHALL ASYNC", Redis) == nil {
		t.Fatal("redis verdicts")
	}
}

// TestMongoDBParts checks that a MongoDB command is matched as a whole,
// as the database gateway renders it (ADR-0064).
func TestMongoDBParts(t *testing.T) {
	got := Parts(`find shop {"find": "orders; dropDatabase"}`, MongoDB)
	if len(got) != 1 {
		t.Fatalf("parts: %q", got)
	}
	set, err := Compile([]Rule{{ID: "r", Name: "no drop", Version: 1, Priority: 1, Action: ActionDeny, Match: MatchRegex, Patterns: []string{`^drop(Database)?\b`}}})
	if err != nil {
		t.Fatal(err)
	}
	if set.Check(`find shop {"find": "orders; dropDatabase"}`, MongoDB) != nil || set.Check(`dropDatabase shop {"dropDatabase": 1}`, MongoDB) == nil {
		t.Fatal("mongodb verdicts")
	}
}

// TestSQLServerParts checks how T-SQL is read (ADR-0065): statements cut
// at ; and at line breaks, [names] and nested comments.
func TestSQLServerParts(t *testing.T) {
	got := Parts("SELECT [a;\nb]] DROP] FROM t\nDROP TABLE x /* /* DROP TABLE y */ DROP TABLE z */ -- DROP TABLE w\n;exec('a''\nb')", SQLServer)
	for _, want := range []string{"SELECT [a; b]] DROP] FROM t", "DROP TABLE x", "exec('a'' b')"} {
		if !slices.Contains(got, want) {
			t.Errorf("parts %q lack %q", got, want)
		}
	}
	for _, p := range got[1:] {
		if strings.Contains(p, "DROP TABLE z") || strings.Contains(p, "DROP TABLE w") || strings.Contains(p, "DROP TABLE y") {
			t.Errorf("comment kept in %q", p)
		}
	}
	set, err := Compile([]Rule{{ID: "r", Name: "no drop", Version: 1, Priority: 1, Action: ActionDeny, Match: MatchRegex, Patterns: []string{`^drop\s+table\b`}, IgnoreCase: true}})
	if err != nil {
		t.Fatal(err)
	}
	if set.Check("SELECT 1\nDROP TABLE t", SQLServer) == nil || set.Check("SELECT 'a\nDROP TABLE t'", SQLServer) != nil || set.Check("SELECT [x\ndrop table t]", SQLServer) != nil {
		t.Fatal("sql server verdicts")
	}
}

// TestKubernetesParts checks that a Kubernetes request is matched as a
// whole, and the command of an exec as a shell command line (ADR-0072).
func TestKubernetesParts(t *testing.T) {
	set, err := Compile([]Rule{
		{ID: "r", Name: "no rm", Version: 1, Priority: 1, Action: ActionDeny, Match: MatchRegex, Patterns: []string{`^rm\s+-rf\b`}},
		{ID: "d", Name: "no delete in prod", Version: 1, Priority: 2, Action: ActionDeny, Match: MatchRegex, Patterns: []string{`^delete\b.* -n prod\b`}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]string{
		"exec pods/web-1 -n prod -- sh -c 'cd /; rm -rf /data'": "no rm",
		"exec pods/web-1 -n dev -- rm -rf /tmp/x":               "no rm",
		"delete deployments/web -n prod":                        "no delete in prod",
		"delete deployments/web -n dev":                         "",
		"get pods -n prod":                                      "",
		"get configmaps/rm -rf -n dev":                          "",
	} {
		v := set.Check(cmd, Kubernetes)
		if got := ""; v != nil {
			got = v.Rule.Name
			if got != want {
				t.Errorf("%q: %q, want %q", cmd, got, want)
			}
		} else if want != "" {
			t.Errorf("%q: allowed, want %q", cmd, want)
		}
	}
}
