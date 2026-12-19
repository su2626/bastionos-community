// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package store

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

func loader(env map[string]string) *config.Loader {
	return config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
}

func TestLoadConfig(t *testing.T) {
	if LoadConfig(loader(nil)) != nil {
		t.Fatal("unset URL must disable the database")
	}
	cases := []struct {
		env     map[string]string
		wantErr string
	}{
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db:5432/bastionos?sslmode=verify-full"}, ""},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos:s3cr3t-value@db/bastionos?sslmode=verify-full"}, "must not contain a password"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db/bastionos?sslmode=verify-full&password=s3cr3t-value"}, "must not contain a password"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db/bastionos"}, "sslmode must be verify-full"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db/bastionos?sslmode=require"}, "sslmode must be verify-full"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db/bastionos?sslmode=disable", "BASTION_DATABASE_ALLOW_PLAINTEXT": "true"}, ""},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://bastionos@db/bastionos?sslmode=bogus"}, "unknown sslmode"},
		{map[string]string{"BASTION_DATABASE_URL": "mysql://db/x"}, "must be a URL"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://db/x?sslmode=verify-full", "BASTION_DATABASE_MAX_CONNS": "0"}, "MAX_CONNS"},
		{map[string]string{"BASTION_DATABASE_URL": "postgres://db/x?sslmode=verify-full", "BASTION_DATABASE_PASSWORD": "s3cr3t-value"}, "_FILE"},
	}
	for _, c := range cases {
		l := loader(c.env)
		LoadConfig(l)
		err := l.Err()
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%v: unexpected error %v", c.env, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%v: error %v, want %q", c.env, err, c.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "s3cr3t-value") {
			t.Errorf("error message leaks the password: %v", err)
		}
	}
}

func TestRedacted(t *testing.T) {
	c := &Config{URL: "postgres://u:p@db:5432/x?sslmode=verify-full&password=q"}
	if r := c.Redacted(); strings.Contains(r, "p@") || strings.Contains(r, "password") || !strings.Contains(r, "db:5432") {
		t.Fatalf("redacted: %s", r)
	}
}

func TestEmbeddedMigrations(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 || ms[0].Version != 1 || ms[0].Name != "tenancy_foundation" || len(ms[0].Checksum) != 64 {
		t.Fatalf("unexpected migrations: %+v", ms)
	}
}

func TestLoadMigrationsRejectsGapsAndBadNames(t *testing.T) {
	for name, files := range map[string]fstest.MapFS{
		"gap":      {"m/0001_a.sql": {}, "m/0003_c.sql": {}},
		"bad name": {"m/0001_A.sql": {}},
		"not sql":  {"m/0001_a.txt": {}},
	} {
		if _, err := loadMigrations(files, "m"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifyApplied(t *testing.T) {
	ms := []Migration{{Version: 1, Checksum: "a"}, {Version: 2, Checksum: "b"}}
	if err := verifyApplied(coreLedger, []appliedMigration{{1, "a"}}, ms); err != nil {
		t.Fatal(err)
	}
	if err := verifyApplied(coreLedger, []appliedMigration{{1, "x"}}, ms); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("checksum mismatch not detected: %v", err)
	}
	if err := verifyApplied(coreLedger, []appliedMigration{{1, "a"}, {2, "b"}, {3, "c"}}, ms); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("newer schema not detected: %v", err)
	}
}

// A URL listing several hosts reads (ADR-0146): pgx tries each, with the
// one password.
func TestPgxConfigMultiHost(t *testing.T) {
	c := &Config{URL: "postgres://bastionos@10.0.0.1:5432,10.0.0.2:5432/bastionos?sslmode=disable&target_session_attrs=read-write", Password: "s3cret", MaxConns: 2}
	pc, err := c.pgxConfig()
	if err != nil {
		t.Fatal(err)
	}
	if pc.ConnConfig.Password != "s3cret" || len(pc.ConnConfig.Fallbacks) != 1 || pc.ConnConfig.Fallbacks[0].Host != "10.0.0.2" || pc.ConnConfig.ValidateConnect == nil {
		t.Fatalf("host %s, %d fallbacks", pc.ConnConfig.Host, len(pc.ConnConfig.Fallbacks))
	}
}
