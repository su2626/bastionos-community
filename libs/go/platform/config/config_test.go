// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) Getenv {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaultsAndOverrides(t *testing.T) {
	l := NewWith(envMap(map[string]string{
		"BASTION_HTTP_ADDR":   ":9000",
		"BASTION_DRAIN_DELAY": "2s",
		"BASTION_LIST":        " a, ,b ,",
		"BASTION_FLAG":        "true",
		"BASTION_N":           "42",
	}))
	b := LoadBase(l)
	if b.HTTPAddr != ":9000" || b.DrainDelay != 2*time.Second || b.ShutdownTimeout != 25*time.Second {
		t.Fatalf("unexpected base config: %+v", b)
	}
	if got := l.List("LIST"); strings.Join(got, "|") != "a|b" {
		t.Fatalf("List = %q", got)
	}
	if !l.Bool("FLAG", false) || l.Int("N", 0) != 42 {
		t.Fatal("typed getters failed")
	}
	if err := l.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInvalidValuesAreAllReported(t *testing.T) {
	l := NewWith(envMap(map[string]string{
		"BASTION_LOG_LEVEL":   "verbose",
		"BASTION_DRAIN_DELAY": "-1s",
		"BASTION_N":           "x",
	}))
	LoadBase(l)
	l.Int("N", 0)
	err := l.Err()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"LOG_LEVEL", "DRAIN_DELAY", "BASTION_N"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestSecretFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := NewWith(envMap(map[string]string{"BASTION_DB_PASSWORD_FILE": p}))
	if got := l.Secret("DB_PASSWORD"); got != "s3cr3t" {
		t.Fatalf("Secret = %q", got)
	}
	if l.Err() != nil {
		t.Fatal(l.Err())
	}
}

func TestInlineSecretRejectedWithoutLeakingValue(t *testing.T) {
	l := NewWith(envMap(map[string]string{"BASTION_DB_PASSWORD": "leak-me"}))
	if got := l.Secret("DB_PASSWORD"); got != "" {
		t.Fatalf("inline secret accepted: %q", got)
	}
	err := l.Err()
	if err == nil {
		t.Fatal("expected error for inline secret")
	}
	if strings.Contains(err.Error(), "leak-me") {
		t.Fatal("error message leaks the secret value")
	}
}

func TestMissingSecretFile(t *testing.T) {
	l := NewWith(envMap(map[string]string{"BASTION_X_FILE": "/nonexistent/secret"}))
	l.Secret("X")
	if l.Err() == nil {
		t.Fatal("expected error")
	}
}

func TestStringOrEmptyKeepsExplicitEmpty(t *testing.T) {
	l := NewWith(envMap(map[string]string{"BASTION_EMPTY": "", "BASTION_SET": " :1 "}))
	if got := l.StringOrEmpty("EMPTY", ":9090"); got != "" {
		t.Fatalf("explicit empty = %q", got)
	}
	if got := l.StringOrEmpty("SET", ":9090"); got != ":1" {
		t.Fatalf("set = %q", got)
	}
	if got := l.StringOrEmpty("ABSENT", ":9090"); got != ":9090" {
		t.Fatalf("absent = %q", got)
	}
}
