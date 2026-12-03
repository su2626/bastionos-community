// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// TestOraclePolicyReading checks that the command policies read Oracle's
// literals and blocks as Oracle does.
func TestOraclePolicyReading(t *testing.T) {
	set, err := cmdpolicy.Compile(noDrops)
	if err != nil {
		t.Fatal(err)
	}
	for q, refused := range map[string]bool{
		"SELECT 1 FROM dual;\nDROP TABLE t":               true,
		"SELECT q'[;\nDROP TABLE t]' FROM dual":           false,
		"BEGIN NULL; END;\n/\nDROP TABLE t":               true,
		"SELECT 'x' FROM dual -- ;\n":                     false,
		"SELECT 1 FROM dual /* ; DROP TABLE t */":         false,
		"BEGIN EXECUTE IMMEDIATE 'x'; DROP TABLE t; END;": true,
	} {
		if got := set.Check(q, cmdpolicy.Oracle) != nil; got != refused {
			t.Errorf("%q: refused %v, want %v", q, got, refused)
		}
	}
	for q, want := range map[string]string{
		"ALTER USER bob IDENTIFIED BY s3cret":                        "ALTER USER bob IDENTIFIED BY ***",
		`CREATE USER bob IDENTIFIED BY "p w;d" QUOTA 1M ON users`:    `CREATE USER bob IDENTIFIED BY *** QUOTA 1M ON users`,
		"ALTER USER bob IDENTIFIED BY new1 REPLACE old1":             "ALTER USER bob IDENTIFIED BY *** REPLACE ***",
		"ALTER USER bob PASSWORD EXPIRE":                             "ALTER USER bob PASSWORD EXPIRE",
		`ALTER USER bob IDENTIFIED BY /* rotation */ "Secret123"`:    `ALTER USER bob IDENTIFIED BY /* rotation */ ***`,
		"ALTER USER bob IDENTIFIED /* c */ BY s3cret":                "ALTER USER bob IDENTIFIED /* c */ BY ***",
		"ALTER USER bob IDENTIFIED -- c\nBY\n-- d\ns3cret":           "ALTER USER bob IDENTIFIED -- c\nBY\n-- d\n***",
		"ALTER USER bob IDENTIFIED BY n1 /* x */ REPLACE /* y */ o1": "ALTER USER bob IDENTIFIED BY *** /* x */ REPLACE /* y */ ***",
		`alter user bob identified by"q"replace"o"`:                  `alter user bob identified by***replace***`,
	} {
		if got := dbcore.Statement(q, dbcore.Oracle); got.Command != want || got.Redacted != (want != q) {
			t.Errorf("%q: %q (redacted %v), want %q", q, got.Command, got.Redacted, want)
		}
	}
}
