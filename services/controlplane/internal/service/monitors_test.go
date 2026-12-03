// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestMonitors covers live monitoring (ADR-0036): who may ask, with a
// reason, a ticket redeemed once by the gateway that holds the connection,
// checked again at each heartbeat, audited at its start and its end.
func TestMonitors(t *testing.T) {
	a := newTestAPI(t)
	a.srv.SupervisionLinks = enterpriseLinks{a.db} // live monitoring is Enterprise Standard
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	aliceS, audreyS, bobS := a.login("alice"), a.login("audrey"), a.login("bob")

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
	handler := func(peer string) *gatewayClient {
		mux := http.NewServeMux()
		(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Authz: a.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Peer: func(*http.Request) string { return peer }}).Register(mux)
		return &gatewayClient{t: t, mux: mux}
	}
	gw, other := handler(sshGateway), handler("spiffe://bastionos/gateway/ssh/gw-1")

	// Bob opens a web terminal: an active connection held by gw.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	tickets := base + "/connections/" + g.ID.String() + "/monitor-tickets"
	// Not yet started: nothing to watch.
	expect(t, aliceS.do(http.MethodPost, tickets, `{"reason":"incident 42"}`), http.StatusConflict, "CONNECTION_ENDED")
	expect(t, gw.post("/connections/"+g.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// Who may ask: sessions:monitor, with a reason.
	expect(t, bobS.do(http.MethodPost, tickets, `{"reason":"curious"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, audreyS.do(http.MethodPost, tickets, `{"reason":"audit"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, aliceS.do(http.MethodPost, tickets, `{"reason":"  "}`), http.StatusBadRequest, "")
	expect(t, aliceS.do(http.MethodPost, base+"/connections/"+uuid.NewString()+"/monitor-tickets", `{"reason":"x"}`), http.StatusNotFound, "")
	issue := func() string {
		t.Helper()
		rec := aliceS.do(http.MethodPost, tickets, `{"reason":"incident 42"}`)
		expect(t, rec, http.StatusCreated, "")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
		}
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}

	// Only the gateway that holds the connection, once.
	expect(t, other.post("/monitors", gatewayapi.MonitorRequest{Ticket: issue()}), http.StatusConflict, gatewayapi.CodeConnectionElsewhere)
	tk := issue()
	rec = gw.post("/monitors", gatewayapi.MonitorRequest{Ticket: tk})
	expect(t, rec, http.StatusOK, "")
	m := decode[gatewayapi.Monitor](t, rec)
	if m.ConnectionID != g.ID || m.OrgID != acme.ID {
		t.Fatalf("monitor: %+v", m)
	}
	expect(t, gw.post("/monitors", gatewayapi.MonitorRequest{Ticket: tk}), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, gw.post("/monitors", gatewayapi.MonitorRequest{Ticket: "nonsense"}), http.StatusUnauthorized, "UNAUTHENTICATED")
	beat := func(c *gatewayClient, id uuid.UUID) (bool, int) {
		t.Helper()
		rec := c.post("/monitors/"+id.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
		if rec.Code != http.StatusOK {
			return false, rec.Code
		}
		return decode[gatewayapi.MonitorHeartbeatResponse](t, rec).Continue, rec.Code
	}
	if ok, code := beat(gw, m.ID); !ok || code != http.StatusOK {
		t.Fatalf("heartbeat: %v %d", ok, code)
	}
	if _, code := beat(other, m.ID); code != http.StatusNotFound {
		t.Fatalf("heartbeat of another gateway: %d", code)
	}

	// The permission withdrawn: the view stops at the next heartbeat.
	second := gw.post("/monitors", gatewayapi.MonitorRequest{Ticket: issue()})
	expect(t, second, http.StatusOK, "")
	m2 := decode[gatewayapi.Monitor](t, second)
	bindings, err := a.authz.Bindings(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings {
		if b.UserID == alice.ID {
			if err := a.authz.Unbind(ctx, acme.ID, b.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ok, _ := beat(gw, m2.ID); ok {
		t.Fatal("a watcher without sessions:monitor kept watching")
	}
	rec = gw.post("/monitors/"+m2.ID.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
	if r := decode[gatewayapi.MonitorHeartbeatResponse](t, rec); r.Reason != "monitor_revoked" {
		t.Fatalf("revoked heartbeat: %+v", r)
	}

	// Ends are recorded once and audited.
	for range 2 {
		expect(t, gw.post("/monitors/"+m.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "client_disconnected"}),
			http.StatusNoContent, "")
	}
	expect(t, gw.post("/monitors/"+m2.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "monitor_revoked"}), http.StatusNoContent, "")
	if _, code := beat(gw, m.ID); code != http.StatusNotFound {
		t.Fatalf("heartbeat of an ended view: %d", code)
	}
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	started, ended := 0, 0
	for _, r := range recs {
		e := string(r.Envelope)
		if strings.Contains(e, connect.SessionMonitored) {
			started++
			if !strings.Contains(e, "incident 42") || !strings.Contains(e, alice.ID.String()) || !strings.Contains(e, bob.ID.String()) {
				t.Fatalf("monitored event: %s", e)
			}
		}
		if strings.Contains(e, connect.SessionMonitorEnded) {
			ended++
		}
	}
	if started != 2 || ended != 2 {
		t.Fatalf("audited: %d started, %d ended", started, ended)
	}

	// An ended connection cannot be watched.
	expect(t, gw.post("/connections/"+g.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "target_closed"}), http.StatusNoContent, "")
	expect(t, a.login("carol").do(http.MethodPost, tickets, `{"reason":"too late"}`), http.StatusConflict, "CONNECTION_ENDED")
}
