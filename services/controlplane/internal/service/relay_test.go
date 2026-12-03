// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestViewRelay covers live views between replicas of one gateway identity
// (ADR-0038): the replica that redeems a ticket of a connection another
// instance holds is told where to relay; the holder checks the view before
// serving it, and only while it is in force.
func TestViewRelay(t *testing.T) {
	a := newTestAPI(t)
	a.srv.SupervisionLinks = enterpriseLinks{a.db} // live monitoring is Enterprise Standard
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	aliceS, bobS := a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	replica := func(peer, instance, url string) *gatewayClient {
		mux := http.NewServeMux()
		(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Authz: a.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Peer: func(*http.Request) string { return peer }}).Register(mux)
		return &gatewayClient{t: t, mux: mux, instance: instance, peer: url}
	}
	// Two replicas sharing the gateway's identity, and a gateway of another one.
	gwA := replica(sshGateway, "ssh-gateway-a", "https://10.1.0.1:8444")
	gwB := replica(sshGateway, "ssh-gateway-b", "https://10.1.0.2:8444")
	other := replica("spiffe://bastionos/gateway/ssh/elsewhere", "ssh-gateway-c", "https://10.1.0.3:8444")

	// Bob's terminal, held by replica A.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = gwA.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	expect(t, gwA.post("/connections/"+g.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	issue := func() string {
		t.Helper()
		rec := aliceS.do(http.MethodPost, base+"/connections/"+g.ID.String()+"/monitor-tickets", `{"reason":"incident 7"}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}

	// Another identity is still refused; the holder serves directly.
	expect(t, other.post("/monitors", gatewayapi.MonitorRequest{Ticket: issue()}), http.StatusConflict, gatewayapi.CodeConnectionElsewhere)
	rec = gwA.post("/monitors", gatewayapi.MonitorRequest{Ticket: issue()})
	expect(t, rec, http.StatusOK, "")
	if m := decode[gatewayapi.Monitor](t, rec); m.RelayURL != "" {
		t.Fatalf("the holder was told to relay: %+v", m)
	}

	// Replica B redeems and is told where A is.
	rec = gwB.post("/monitors", gatewayapi.MonitorRequest{Ticket: issue()})
	expect(t, rec, http.StatusOK, "")
	m := decode[gatewayapi.Monitor](t, rec)
	if m.RelayURL != "https://10.1.0.1:8444" {
		t.Fatalf("relay: %+v", m)
	}
	// B keeps the view's life: its heartbeats are answered.
	rec = gwB.post("/monitors/"+m.ID.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
	expect(t, rec, http.StatusOK, "")
	if !decode[gatewayapi.MonitorHeartbeatResponse](t, rec).Continue {
		t.Fatal("relayed view stopped")
	}

	// A checks the view before serving it; B, which does not hold the
	// connection, and another identity cannot.
	relay := func(c *gatewayClient, kind string, id uuid.UUID) *gatewayapi.RelayedView {
		t.Helper()
		rec := c.post("/views/relay", gatewayapi.RelayRequest{OrgID: acme.ID, Kind: kind, ID: id})
		if rec.Code != http.StatusOK {
			expect(t, rec, http.StatusNotFound, gatewayapi.CodeState)
			return nil
		}
		r := decode[gatewayapi.RelayedView](t, rec)
		return &r
	}
	if r := relay(gwA, connect.ViewMonitor, m.ID); r == nil || r.ConnectionID != g.ID || r.GuestID != nil {
		t.Fatalf("relayed view: %+v", r)
	}
	if relay(gwB, connect.ViewMonitor, m.ID) != nil || relay(other, connect.ViewMonitor, m.ID) != nil ||
		relay(gwA, connect.ViewJoin, m.ID) != nil || relay(gwA, "other", m.ID) != nil || relay(gwA, connect.ViewMonitor, uuid.New()) != nil {
		t.Fatal("a view relayed without being checked")
	}
	// Once ended, it is no longer served.
	expect(t, gwB.post("/monitors/"+m.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "client_disconnected"}),
		http.StatusNoContent, "")
	if relay(gwA, connect.ViewMonitor, m.ID) != nil {
		t.Fatal("an ended view relayed")
	}

	// Malformed routing data is ignored, never trusted: a replica without
	// a peer URL cannot be relayed to.
	noPeer := replica(sshGateway, "ssh-gateway-d", "http://10.1.0.4:8444")
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = noPeer.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g2 := decode[gatewayapi.Grant](t, rec)
	expect(t, noPeer.post("/connections/"+g2.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	rec = aliceS.do(http.MethodPost, base+"/connections/"+g2.ID.String()+"/monitor-tickets", `{"reason":"incident 8"}`)
	expect(t, rec, http.StatusCreated, "")
	expect(t, gwB.post("/monitors", gatewayapi.MonitorRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket}), http.StatusConflict, gatewayapi.CodeConnectionElsewhere)
}
