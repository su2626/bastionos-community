// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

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
	store := leases.New(a.db)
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
	// The Enterprise build runs replicas: every instance has its lease.
	take(gw(sshGateway, nil), "ssh-3/c", false, http.StatusNoContent)
	// Other callers have none.
	take(gw("spiffe://bastionos/module/x", store), "m", false, http.StatusForbidden)
}
