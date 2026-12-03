// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"testing"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// A module's events land in a category, so a destination that filters by
// category still receives them (ADR-0075).
func TestInCategory(t *testing.T) {
	for _, c := range []struct {
		schema, category string
		want             bool
	}{
		{"bastionos.audit.access.decision/v1", "access", true},
		{"bastionos.audit.access_workflow.request.approved/v1", "access", true},
		{"bastionos.audit.access_workflow.request.approved/v1", "admin", false},
		{"bastionos.audit.session.started/v1", "access", false},
		{"bastionos.audit.session.command_review/v1", "command", true},
		{"bastionos.audit.session.command_review/v1", "session", false},
	} {
		if got := InCategory(c.schema, c.category); got != c.want {
			t.Errorf("InCategory(%q, %q) = %v", c.schema, c.category, got)
		}
	}
}
