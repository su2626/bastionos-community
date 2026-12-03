// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestLostConnections covers connections whose gateway was lost
// (ADR-0039): those no gateway reported for the delay are ended once, as
// failed with gateway_lost and audited; a gateway that comes back is told
// the connection ended; reported ones are left alone.
func TestLostConnections(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	open := func() uuid.UUID {
		t.Helper()
		rec := gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
			ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.Grant](t, rec).ID
	}
	state := func(id uuid.UUID, op string, body gatewayapi.StateRequest) int {
		body.OrgID = acme.ID
		return gw.post("/connections/"+id.String()+"/"+op, body).Code
	}

	// One connection started and reported, one authorized and never
	// started, one already ended.
	active, pending, closed := open(), open(), open()
	if state(active, "start", gatewayapi.StateRequest{}) != http.StatusNoContent ||
		state(active, "heartbeat", gatewayapi.StateRequest{}) != http.StatusOK ||
		state(closed, "end", gatewayapi.StateRequest{Reason: "client_disconnected"}) != http.StatusNoContent {
		t.Fatal("set up")
	}

	// Reported within the delay: nothing is ended.
	if n, err := conns.SweepLost(ctx, time.Hour); err != nil || n != 0 {
		t.Fatalf("sweep within the delay: %d %v", n, err)
	}
	// Past it: the two open connections are ended, once.
	time.Sleep(20 * time.Millisecond)
	if n, err := conns.SweepLost(ctx, 10*time.Millisecond); err != nil || n != 2 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if n, err := conns.SweepLost(ctx, 10*time.Millisecond); err != nil || n != 0 {
		t.Fatalf("second sweep: %d %v", n, err)
	}
	for _, id := range []uuid.UUID{active, pending} {
		c, err := conns.Get(ctx, acme.ID, id)
		if err != nil || c.Status != connect.StatusFailed || c.Reason != connect.ReasonGatewayLost {
			t.Fatalf("lost connection: %+v %v", c, err)
		}
	}
	if c, err := conns.Get(ctx, acme.ID, closed); err != nil || c.Reason != "client_disconnected" {
		t.Fatalf("ended connection changed: %+v %v", c, err)
	}

	// The gateway comes back: its heartbeat is refused, so it cuts the
	// session; its late end changes nothing.
	expect(t, gw.post("/connections/"+active.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusConflict, "CONNECTION_STATE")
	if state(active, "end", gatewayapi.StateRequest{Reason: "control_plane_lost", Failed: true}) != http.StatusNoContent {
		t.Fatal("late end")
	}
	if c, _ := conns.Get(ctx, acme.ID, active); c.Reason != connect.ReasonGatewayLost {
		t.Fatalf("late end changed the reason: %+v", c)
	}

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	lost := 0
	for _, r := range recs {
		e := string(r.Envelope)
		if strings.Contains(e, connect.SessionEnded) && strings.Contains(e, connect.ReasonGatewayLost) {
			lost++
		}
	}
	if lost != 2 {
		t.Fatalf("audited lost connections: %d", lost)
	}
}
