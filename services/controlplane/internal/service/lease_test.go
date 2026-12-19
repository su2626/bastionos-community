// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api"
	"github.com/su2626/bastionos/services/controlplane/internal/ext"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/leases"
)

// One instance of each gateway in Community (ADR-0114): a second one is
// refused while the first holds its kind's lease.
func TestOneGatewayInstanceInCommunity(t *testing.T) {
	a := newTestAPI(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := func(id string, l gatewayapi.Leases) *gatewayClient {
		mux := http.NewServeMux()
		(&gatewayapi.Handler{Auth: a.auth, Leases: l, Log: log, Peer: func(*http.Request) string { return id }}).Register(mux)
		return &gatewayClient{t: t, mux: mux}
	}
	store := leases.Policy{Store: leases.New(a.db)}
	ssh, db := gw(sshGateway, store), gw(dbGateway, store)
	take := func(g *gatewayClient, holder string, release bool, want int) {
		t.Helper()
		if rec := g.post("/lease", gatewayapi.LeaseRequest{Holder: holder, Release: release}); rec.Code != want {
			t.Fatalf("%s release=%v: %d %s", holder, release, rec.Code, rec.Body)
		}
	}
	take(ssh, "ssh-1/a", false, http.StatusNoContent)
	take(ssh, "ssh-1/a", false, http.StatusNoContent)
	rec := ssh.post("/lease", gatewayapi.LeaseRequest{Holder: "ssh-2/b"})
	expect(t, rec, http.StatusConflict, gatewayapi.CodeSingleInstance)
	// The kind is the caller's identity: the database gateway has its own.
	take(db, "ssh-2/b", false, http.StatusNoContent)
	take(ssh, "ssh-1/a", true, http.StatusNoContent)
	take(ssh, "ssh-2/b", false, http.StatusNoContent)
	take(ssh, "", false, http.StatusBadRequest)
	// No database: every instance serves.
	take(gw(sshGateway, nil), "ssh-3/c", false, http.StatusNoContent)
	// Other callers have none.
	take(gw("spiffe://bastionos/module/x", store), "m", false, http.StatusForbidden)
}

// Enterprise (ADR-0143): Standard puts a second gateway on standby,
// Ultimate lets it serve.
func TestGatewayInstancesInEnterprise(t *testing.T) {
	a := newTestAPI(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mode := leases.ModeStandby
	p := leases.Policy{Store: leases.New(a.db), Mode: func(context.Context) (leases.Mode, error) { return mode, nil }}
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Leases: p, Log: log, Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	ssh := &gatewayClient{t: t, mux: mux}
	if rec := ssh.post("/lease", gatewayapi.LeaseRequest{Holder: "ssh-1/a"}); rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	expect(t, ssh.post("/lease", gatewayapi.LeaseRequest{Holder: "ssh-2/b"}), http.StatusConflict, gatewayapi.CodeStandby)
	mode = leases.ModeEvery
	if rec := ssh.post("/lease", gatewayapi.LeaseRequest{Holder: "ssh-2/b"}); rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// The Community build reads no mode: one instance of each serves.
func TestLeaseModeOnlyInTheEnterpriseBuild(t *testing.T) {
	every := func(api.FeatureGate) func(context.Context) (leases.Mode, error) {
		return func(context.Context) (leases.Mode, error) { return leases.ModeEvery, nil }
	}
	var gate api.FeatureGate = licenseGate{}
	if leaseMode(ext.Extensions{LeaseMode: every}, gate) != nil {
		t.Fatal("Community build with a mode")
	}
	if leaseMode(ext.Extensions{Replicas: true}, gate) != nil {
		t.Fatal("no LeaseMode")
	}
	m := leaseMode(ext.Extensions{Replicas: true, LeaseMode: every}, gate)
	if got, _ := m(t.Context()); got != leases.ModeEvery {
		t.Fatalf("got %v", got)
	}
}

type licenseGate struct{}

func (licenseGate) Opens(context.Context, license.Feature) (bool, error) { return true, nil }
