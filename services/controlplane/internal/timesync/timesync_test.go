// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package timesync

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestNormalizeSource(t *testing.T) {
	good := map[string]string{
		"10.0.0.1":              "10.0.0.1",
		" 192.168.1.10 ":        "192.168.1.10",
		"fd00::1":               "fd00::1",
		"[2001:db8::123]":       "2001:db8::123",
		"::ffff:10.1.2.3":       "10.1.2.3",
		"ntp1.corp.example":     "ntp1.corp.example",
		"CH.Pool.NTP.org.":      "ch.pool.ntp.org",
		"time-1":                "time-1",
		"0.debian.pool.ntp.org": "0.debian.pool.ntp.org",
	}
	for in, want := range good {
		if got, err := NormalizeSource(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0.0.0.0", "::", "224.0.0.1", "fe80::1%eth0", "10.0.0.1:123", "ntp corp", "ntp;reboot",
		"ntp\nserver evil", "-ntp.example", "999.1.1.1", "a..b", "$(id)", strings.Repeat("a", 254), "ntp.example iburst"} {
		if got, err := NormalizeSource(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestNormalize(t *testing.T) {
	if _, err := normalize(ModeHost, []string{"10.0.0.1"}); err == nil {
		t.Fatal("host mode with sources")
	}
	if got, err := normalize(ModeHost, nil); err != nil || len(got) != 0 || got == nil {
		t.Fatalf("host: %v %v", got, err)
	}
	for _, m := range []string{ModePools, ModeServers} {
		if _, err := normalize(m, nil); err == nil {
			t.Fatalf("%s without a source", m)
		}
	}
	if _, err := normalize("ntp", []string{"10.0.0.1"}); err == nil {
		t.Fatal("unknown mode")
	}
	if _, err := normalize(ModeServers, []string{"10.0.0.1", "10.0.0.1"}); err == nil {
		t.Fatal("repeated source")
	}
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = "ntp" + string(rune('a'+i)) + ".example"
	}
	if _, err := normalize(ModeServers, eleven); err == nil {
		t.Fatal("eleven sources")
	}
}

func TestWriteDesired(t *testing.T) {
	var b bytes.Buffer
	if err := WriteDesired(&b, Settings{Mode: ModeServers, Sources: []string{"10.0.0.1", "10.0.0.2"}}); err != nil {
		t.Fatal(err)
	}
	if b.String() != "mode servers\nsource 10.0.0.1\nsource 10.0.0.2\n" {
		t.Fatalf("got %q", b.String())
	}
}

func TestSettingsAndReports(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	s := New(db)
	admin, err := iam.New(db).CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}

	st, err := s.Settings(ctx)
	if err != nil || st.Mode != ModeHost || len(st.Sources) != 0 || st.UpdatedAt != nil {
		t.Fatalf("defaults: %+v, %v", st, err)
	}
	if _, err := s.Set(ctx, ModeServers, nil, admin); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("servers without a source: %v", err)
	}
	st, err = s.Set(ctx, ModeServers, []string{"10.0.0.1", "NTP2.corp.example"}, admin)
	if err != nil || st.Mode != ModeServers || !slices.Equal(st.Sources, []string{"10.0.0.1", "ntp2.corp.example"}) ||
		st.UpdatedByName != "admin" || st.UpdatedAt == nil {
		t.Fatalf("set: %+v, %v", st, err)
	}
	// The same settings again: no new audit event.
	if _, err := s.Set(ctx, ModeServers, []string{"10.0.0.1", "ntp2.corp.example"}, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(ctx, ModePools, DefaultPools, admin); err != nil {
		t.Fatal(err)
	}
	var events int
	if err := db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id = $1 AND schema = $2`, store.SystemOrgID, SettingsChanged).Scan(&events)
	}); err != nil {
		t.Fatal(err)
	}
	if events != 2 {
		t.Fatalf("audit: %d events", events)
	}

	// Reports, one row per host, replaced by the next one.
	off := 1.25
	if err := s.Report(ctx, Host{Node: "bastion-a", Daemon: DaemonChrony, Managed: true, Synchronized: true, Source: "0.pool.ntp.org", OffsetMS: &off}); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(ctx, Host{Node: "bastion-a", Daemon: DaemonChrony, Managed: true, Synchronized: false, Error: "no source answers"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(ctx, Host{Node: "bastion-b", Daemon: DaemonNone, Error: strings.Repeat("é", 400)}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Host{{Node: "bad node", Daemon: DaemonNone}, {Node: "a", Daemon: "ntpd"}, {Node: "a", Daemon: DaemonNone, Source: "x\ny"}} {
		if err := s.Report(ctx, bad); !errors.Is(err, ErrInvalidReport) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	hosts, err := s.Hosts(ctx)
	if err != nil || len(hosts) != 2 || hosts[0].Node != "bastion-a" || hosts[0].Synchronized || hosts[0].OffsetMS != nil ||
		hosts[0].Error != "no source answers" || len(hosts[1].Error) > maxError || !hosts[0].Current(time.Now()) {
		t.Fatalf("hosts: %+v, %v", hosts, err)
	}
	if ok, err := s.Forget(ctx, "bastion-b"); !ok || err != nil {
		t.Fatalf("forget: %v %v", ok, err)
	}
}
