// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/usagereport"
)

// The usage report (ADR-0133): nothing without an Enterprise license; with
// one, the document as stored, the installation ID and the counts the
// seats and the asset cap use.
func TestUsageReport(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin-usage")
	rep, err := s.UsageReport(ctx, "1.6.0")
	if err != nil || rep != nil {
		t.Fatalf("no license: %+v %v", rep, err)
	}
	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc := licenseDoc(t, editionPayload("lic-usage", license.EditionStandard, st.InstallationID.String()))
	if _, err := s.Import(ctx, admin, doc, registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	rep, err = s.UsageReport(ctx, "1.6.0")
	if err != nil || rep == nil {
		t.Fatalf("report: %v", err)
	}
	st, err = s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != usagereport.Format || rep.License != string(doc) || rep.InstallationID != st.InstallationID.String() ||
		rep.Version != "1.6.0" || !rep.MeasuredAt.Equal(*clock) || rep.Assets != st.Assets.Used ||
		rep.PrivilegedUsers != st.Seats.Used || rep.Organizations < 1 {
		t.Fatalf("report: %+v", rep)
	}
}
