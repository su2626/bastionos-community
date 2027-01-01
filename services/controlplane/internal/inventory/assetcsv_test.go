// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestParseAssetCSV(t *testing.T) {
	// Semicolons, as a spreadsheet in French writes them, a byte order
	// mark, columns in another order, a display name for the platform, a
	// formula guarded by the export, a blank line.
	in := "\xef\xbb\xbfPlatform;Name;Address;Protocols;Node;Tags;Description;Status\r\n" +
		"Windows;dc-01;10.0.0.5;rdp ssh:2222;/Paris/Servers/;Prod, AD;'=1+1;disabled\r\n" +
		"\r\n" +
		"linux;web-01;Web-01.Example.com.;;;;;\r\n" +
		"plan9;x;10.0.0.1;;;;;\r\n" +
		"linux;bad;127.0.0.1;;;;;\r\n" +
		"linux;p;10.0.0.2;rdp;;;;\r\n" +
		"linux;WEB-01;10.0.0.3;;;;;\r\n" +
		"linux;t;10.0.0.4;;;bad tag!;;\r\n" +
		"linux;s;10.0.0.6;;;;;gone\r\n"
	rows, err := ParseAssetCSV([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 {
		t.Fatalf("%d rows", len(rows))
	}
	dc := rows[0]
	if dc.Code != "" || dc.Platform != "windows" || dc.Name != "dc-01" || dc.Line != 2 ||
		!slices.Equal(dc.Protocols, []Protocol{{"rdp", 3389}, {"ssh", 2222}}) || !slices.Equal(dc.Node, []string{"Paris", "Servers"}) ||
		!slices.Equal(dc.Tags, []string{"ad", "prod"}) || dc.Description == nil || *dc.Description != "=1+1" || dc.Status != "disabled" {
		t.Errorf("dc-01: %+v", dc)
	}
	if w := rows[1]; w.Code != "" || w.Address != "web-01.example.com" || w.Protocols != nil || w.Node != nil || w.Tags != nil ||
		w.Description != nil || w.Status != "" || w.Line != 4 {
		t.Errorf("web-01: %+v", w)
	}
	for i, want := range []string{CSVUnknownPlatform, CSVInvalidAddress, CSVInvalidProtocols, CSVDuplicateName, CSVInvalidTags, CSVInvalidStatus} {
		if got := rows[i+2].Code; got != want {
			t.Errorf("row %d: %q, want %q", i+2, got, want)
		}
	}

	var bad *ErrCSV
	for _, in := range []string{"", "name,address\n", "name,address,platform,colour\nx,1.2.3.4,linux,red\n", "name,address,platform\n",
		"name,address,platform\n\"x,1.2.3.4,linux\n", "name,name,address,platform\n", "\xff\xfe"} {
		if _, err := ParseAssetCSV([]byte(in)); !errors.As(err, &bad) {
			t.Errorf("%q: %v", in, err)
		}
	}
	big := "name,address,platform\n" + strings.Repeat("a,10.0.0.1,linux\n", MaxCSVRows+1)
	if _, err := ParseAssetCSV([]byte(big)); !errors.As(err, &bad) {
		t.Errorf("too many rows: %v", err)
	}
}

func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{"=cmd": "'=cmd", "+1": "'+1", "-x": "'-x", "@a": "'@a", "plain": "plain", "": ""} {
		if got := CSVCell(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
		if got := uncell(CSVCell(in)); got != in {
			t.Errorf("round trip %q: %q", in, got)
		}
	}
}

func TestAssetCSVImportExport(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	paris, err := s.CreateNode(ctx, org.ID, uuid.Nil, "Paris")
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.CreateAsset(ctx, org.ID, AssetCreate{Name: "db-01", Address: "10.0.0.9", Platform: "postgresql", NodeID: paris.ID,
		Description: "keep me", Tags: []string{"sql"}})
	if err != nil {
		t.Fatal(err)
	}

	in := "name,address,platform,protocols,node,zone,tags,description,status\n" +
		"web-01,10.0.0.1,linux,ssh:2222,Paris/Web,,prod,,\n" +
		"web-02,10.0.0.2,linux,,paris/web,,,,disabled\n" +
		"DB-01,10.0.0.10,postgresql,,,,,,\n" +
		"z,10.0.0.3,linux,,,nowhere,,,\n" +
		"bad,10.0.0.4,windows,mysql,,,,,\n"
	rows, err := ParseAssetCSV([]byte(in))
	if err != nil {
		t.Fatal(err)
	}

	// Without updates, the existing asset is skipped; a dry run of the
	// plan changes nothing.
	plan, err := s.PlanAssetImport(ctx, org.ID, rows, false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	actions := func(p AssetImportPlan) []string {
		var out []string
		for _, r := range p.Rows {
			out = append(out, r.Action+":"+r.Code)
		}
		return out
	}
	if got, want := actions(plan), []string{"create:", "create:", "skip:", "fail:" + CSVUnknownZone, "fail:" + CSVInvalidProtocols}; !slices.Equal(got, want) {
		t.Errorf("plan %v, want %v", got, want)
	}
	if len(plan.NewNodes) != 1 || strings.Join(plan.NewNodes[0], "/") != "Paris/Web" {
		t.Errorf("new nodes %v", plan.NewNodes)
	}

	// The edition refuses a platform for the assets created; an update
	// that keeps it is not asked about it.
	closed := func(platform string, _ []Protocol) (string, error) {
		if platform == "linux" || platform == "postgresql" {
			return "EDITION_REQUIRED", nil
		}
		return "", nil
	}
	plan, err = s.PlanAssetImport(ctx, org.ID, rows, true, true, closed)
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Rows[0]; got.Action != CSVFail || got.Code != "EDITION_REQUIRED" {
		t.Errorf("closed: %+v", got)
	}
	if got := plan.Rows[2]; got.Action != CSVUpdate {
		t.Errorf("closed, kept: %+v", got)
	}

	plan, err = s.PlanAssetImport(ctx, org.ID, rows, true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Rows[2]; got.Action != CSVUpdate || !slices.Equal(got.Fields, []string{"name", "address"}) || got.Asset != old.ID {
		t.Errorf("update: %+v", got)
	}
	ids, errs := s.ApplyAssetImport(ctx, org.ID, plan)
	for i, e := range errs {
		if e != nil {
			t.Errorf("row %d: %v", i, e)
		}
	}
	web1, err := s.GetAsset(ctx, org.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	web2, err := s.GetAsset(ctx, org.ID, ids[1])
	if err != nil {
		t.Fatal(err)
	}
	if web1.NodeID == uuid.Nil || web1.NodeID != web2.NodeID || web1.Protocols[0].Port != 2222 || web2.Status != iam.StatusDisabled ||
		!slices.Equal(web1.Tags, []string{"prod"}) {
		t.Errorf("created %+v %+v", web1, web2)
	}
	db1, err := s.GetAsset(ctx, org.ID, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Empty cells keep what the asset had.
	if db1.Name != "DB-01" || db1.Address != "10.0.0.10" || db1.Description != "keep me" || db1.NodeID != paris.ID || !slices.Equal(db1.Tags, []string{"sql"}) {
		t.Errorf("updated %+v", db1)
	}

	// The same file again changes nothing.
	plan, err = s.PlanAssetImport(ctx, org.ID, rows, true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := actions(plan)[:3]; !slices.Equal(got, []string{"unchanged:", "unchanged:", "unchanged:"}) {
		t.Errorf("again %v", got)
	}

	// The export reads back as the same assets.
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(AssetCSVHeader); err != nil {
		t.Fatal(err)
	}
	n, err := s.ExportAssets(ctx, org.ID, AssetFilter{}, w.Write)
	w.Flush()
	if err != nil || n != 3 {
		t.Fatalf("export %d %v", n, err)
	}
	if !strings.Contains(buf.String(), "web-01,10.0.0.1,linux,ssh:2222,Paris/Web,,prod,,active") {
		t.Errorf("export:\n%s", buf.String())
	}
	back, err := ParseAssetCSV(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	plan, err = s.PlanAssetImport(ctx, org.ID, back, true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range plan.Rows {
		if r.Action != CSVUnchanged {
			t.Errorf("round trip %s: %s %v", r.Row.Name, r.Action, r.Fields)
		}
	}
	if err := s.AssetImported(ctx, org.ID, map[string]int{"create": 2}, false); err != nil {
		t.Fatal(err)
	}

	// The edition is asked only about what an update changes: a closed
	// platform kept still takes a description.
	rows, err = ParseAssetCSV([]byte("name,address,platform,description\nDB-01,10.0.0.10,postgresql,new words\n"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err = s.PlanAssetImport(ctx, org.ID, rows, true, true, func(platform string, protocols []Protocol) (string, error) {
		if platform != "" || protocols != nil {
			return "EDITION_REQUIRED", nil
		}
		return "", nil
	})
	if err != nil || plan.Rows[0].Action != CSVUpdate {
		t.Fatalf("kept platform: %+v %v", plan.Rows, err)
	}

	// The cap stops the creations only, and a refused row leaves no folder.
	s.Admit = func(context.Context, pgx.Tx) error { return ErrAssetLimit }
	rows, err = ParseAssetCSV([]byte("name,address,platform,node,status\n" +
		"new-1,10.0.1.1,linux,Lyon/New,\nweb-01,10.0.0.1,linux,,disabled\nnew-2,10.0.1.2,linux,,\n"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err = s.PlanAssetImport(ctx, org.ID, rows, true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, errs = s.ApplyAssetImport(ctx, org.ID, plan)
	if !errors.Is(errs[0], ErrAssetLimit) || errs[1] != nil || !errors.Is(errs[2], ErrNotTried) {
		t.Errorf("capped: %v", errs)
	}
	if a, err := s.GetAsset(ctx, org.ID, web1.ID); err != nil || a.Status != iam.StatusDisabled {
		t.Errorf("update after the cap: %+v %v", a, err)
	}
	nodes, _, err := s.ListNodes(ctx, org.ID, iam.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name == "Lyon" || n.Name == "New" {
			t.Errorf("folder %q left by a refused row", n.Name)
		}
	}
}
