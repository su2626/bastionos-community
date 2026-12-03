// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestTelnetTargets (ADR-0074): a Telnet target is decided for the
// protocol telnet, from the web terminal (mode telnet) and from an SSH
// client when the asset offers Telnet and not SSH, and only for a gateway
// that reaches Telnet targets.
func TestTelnetTargets(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice, bobC := a.login("alice"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()

	// sw-01 offers Telnet only; rt-01 both.
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"sw-01","address":"10.0.0.7","platform":"network","protocols":[{"name":"telnet","port":23}]}`)
	expect(t, rec, http.StatusCreated, "")
	sw := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"rt-01","address":"10.0.0.8","platform":"network","protocols":[{"name":"ssh","port":22},{"name":"telnet","port":2323}]}`)
	expect(t, rec, http.StatusCreated, "")
	rt := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	for _, asset := range []string{sw.String(), rt.String()} {
		rec = alice.do(http.MethodPost, base+"/assets/"+asset+"/accounts", `{"username":"admin","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "device password"}); err != nil {
			t.Fatal(err)
		}
	}
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	tickets := base + "/terminal-tickets"
	ticket := func(body string) string {
		rec := bobC.do(http.MethodPost, tickets, body)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	protocolOf := func(g gatewayapi.Grant) string {
		var p string
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT protocol FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&p)
		}); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// SSH access does not open Telnet: the decision is for telnet.
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+rt.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"admin","asset":"rt-01","mode":"telnet"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"telnet","effect":"allow","protocols":["telnet"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+sw.String()+`","`+rt.String()+`"]}}`),
		http.StatusCreated, "")

	// The console lists the Telnet targets with their Telnet port.
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=telnet", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, `"name":"sw-01"`) || !strings.Contains(body, `"ssh_port":2323`) || !strings.Contains(body, `"ssh_port":23,`) {
		t.Fatalf("telnet targets: %s", body)
	}

	// A gateway that does not reach Telnet targets would open SSH.
	tk := ticket(`{"account":"admin","asset":"rt-01","mode":"telnet"}`)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk, EnforcesActions: true, Modes: true}), http.StatusConflict, "GATEWAY_OUTDATED")
	tk = ticket(`{"account":"admin","asset":"rt-01","mode":"telnet"}`)
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk, EnforcesActions: true, Modes: true, Telnet: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Mode != connect.ModeTelnet || g.Protocol != "telnet" || g.Port != 2323 || g.Username != "admin" || g.Credential.Token == "" {
		t.Fatalf("grant: %+v", g)
	}
	if p := protocolOf(g); p != "telnet" {
		t.Fatalf("connection protocol %q", p)
	}

	// An SSH client: by SSH when the asset offers it, by Telnet when it
	// offers Telnet only, and only through a gateway that says it can.
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	session := decode[gatewayapi.SessionResponse](t, rec).Session
	connectTo := func(asset string, telnet bool) *gatewayapi.Grant {
		rec := gw.post("/connections", gatewayapi.ConnectionRequest{Session: session, Account: "admin", Asset: asset, Protocol: "ssh",
			EnforcesActions: true, ClientAddress: "192.0.2.10", Telnet: telnet})
		if rec.Code != http.StatusOK {
			return nil
		}
		g := decode[gatewayapi.Grant](t, rec)
		return &g
	}
	if g := connectTo("rt-01", true); g == nil || g.Protocol != "" || g.Port != 22 || protocolOf(*g) != "ssh" {
		t.Fatalf("rt-01 by SSH: %+v", g)
	}
	if g := connectTo("sw-01", true); g == nil || g.Protocol != "telnet" || g.Port != 23 || protocolOf(*g) != "telnet" {
		t.Fatalf("sw-01 by Telnet: %+v", g)
	}
	if g := connectTo("sw-01", false); g != nil {
		t.Fatalf("sw-01 through a gateway without Telnet: %+v", g)
	}
}
