// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package datamask

import (
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Deeply nested calls must not make the check quadratic.
func TestRefusedDeepNestingIsLinear(t *testing.T) {
	const n = 60000
	q := "SELECT " + strings.Repeat("abs(", n) + "1" + strings.Repeat(")", n)
	start := time.Now()
	_ = wholeRow(q, cmdpolicy.PostgreSQL)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}
