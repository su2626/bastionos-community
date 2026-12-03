// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestSQLWorkbenchTickets covers the tickets of the SQL workbench
// (ADR-0073): asked for in the console, for an account of a database the
// access policies open; redeemed once by the database gateway, whose own
// client gives the ticket as its password; decided for the console session
// that asked for it.
func TestSQLWorkbenchTickets(t *testing.T) {
	a := newTestAPI(t)
	a.databaseProtocols()
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carolU := a.user(acme.ID, "carol", "")
	alice, bobC, carol := a.login("alice"), a.login("bob"), a.login("carol")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	appRO := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, appRO, inventory.Secret{Password: "database password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql","ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`","`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	// carol may only download: no workbench for her.
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"files","effect":"allow","actions":["download"],"subjects":{"users":["`+carolU.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	peer := dbGateway
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	type ticket struct {
		Ticket   string `json:"ticket"`
		Mode     string `json:"mode"`
		Protocol string `json:"protocol"`
	}
	issue := func(s *session, body string) ticket {
		t.Helper()
		rec := s.do(http.MethodPost, base+"/terminal-tickets", body)
		expect(t, rec, http.StatusCreated, "")
		return decode[ticket](t, rec)
	}
	open := func(tk, user, protocol string) *httptest.ResponseRecorder {
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: tk, User: user, Protocol: protocol, ClientAddress: "127.0.0.1"})
	}

	// Only a database the access policies open to connect.
	expect(t, bobC.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01","mode":"sql"}`), http.StatusConflict, "NOT_SQL")
	expect(t, bobC.do(http.MethodPost, base+"/terminal-tickets", `{"account":"nobody","asset":"pg-prod","mode":"sql"}`), http.StatusNotFound, "")
	expect(t, carol.do(http.MethodPost, base+"/terminal-tickets", `{"account":"app_ro","asset":"pg-prod","mode":"sql"}`), http.StatusForbidden, "ACCESS_DENIED")

	tk := issue(bobC, `{"account":"app_ro","asset":"PG-PROD","mode":"sql"}`)
	if tk.Mode != "sql" || tk.Protocol != "postgresql" {
		t.Fatalf("ticket: %+v", tk)
	}
	// Only the database gateway redeems it, for the ticket's user, account
	// and asset, on an SQL protocol.
	peer = sshGateway
	expect(t, open(tk.Ticket, "bob#app_ro@pg-prod", "postgresql"), http.StatusForbidden, "FORBIDDEN")
	peer = dbGateway
	for _, c := range []struct{ user, protocol string }{
		{"alice#app_ro@pg-prod", "postgresql"}, {"bob#root@web-01", "postgresql"}, {"bob#app_ro@pg-prod", "redis"},
	} {
		if rec := open(tk.Ticket, c.user, c.protocol); rec.Code == http.StatusOK {
			t.Fatalf("%+v opened a connection", c)
		}
	}
	// A refused user name used the ticket: the console asks for another.
	expect(t, open(tk.Ticket, "bob#app_ro@pg-prod", "postgresql"), http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)

	tk = issue(bobC, `{"account":"app_ro","asset":"pg-prod","mode":"sql"}`)
	rec = open(tk.Ticket, "bob#app_ro@PG-Prod", "postgresql")
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.AccountID != appRO || g.Port != 5432 || g.Username != "app_ro" || g.Credential.Token == "" || g.Address != "10.0.0.5" {
		t.Fatalf("grant: %+v", g)
	}
	// The connection is bob's, from the address the console was used from,
	// not the gateway's own loopback.
	var user uuid.UUID
	var protocol, client string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT user_id, protocol, client_address FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).
			Scan(&user, &protocol, &client)
	}); err != nil || user != bob.ID || protocol != "postgresql" || client == "127.0.0.1" || client == "" {
		t.Fatalf("connection %v %s %q %v", user, protocol, client, err)
	}
	// Once only.
	expect(t, open(tk.Ticket, "bob#app_ro@pg-prod", "postgresql"), http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)

	// A terminal's ticket opens no database session, and the workbench's
	// opens no terminal.
	shell := issue(bobC, `{"account":"root","asset":"web-01"}`)
	expect(t, open(shell.Ticket, "bob#root@web-01", "postgresql"), http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)
	tk = issue(bobC, `{"account":"app_ro","asset":"pg-prod","mode":"sql"}`)
	peer = sshGateway
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk.Ticket, EnforcesActions: true, Modes: true}),
		http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)
	peer = dbGateway

	// Oracle (ADR-0088): the workbench opens it, with a ticket; no token
	// is issued for it, and none is redeemed.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"ora-01","address":"10.0.0.9","platform":"oracle"}`)
	expect(t, rec, http.StatusCreated, "")
	ora := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+ora.String()+"/accounts", `{"username":"hr","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	hr := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, hr, inventory.Secret{Password: "oracle password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"oracle","effect":"allow","protocols":["oracle"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+ora.String()+`"]}}`),
		http.StatusCreated, "")
	tk = issue(bobC, `{"account":"hr","asset":"ora-01","mode":"sql"}`)
	if tk.Protocol != "oracle" {
		t.Fatalf("oracle ticket: %+v", tk)
	}
	rec = open(tk.Ticket, "bob#hr@ora-01", "oracle")
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.AccountID != hr || g.Port != 1521 || g.Credential.Token == "" {
		t.Fatalf("oracle grant: %+v", g)
	}
	expect(t, bobC.do(http.MethodPost, base+"/database-tokens", `{"account":"hr","asset":"ora-01"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, open("bdt_anything", "bob#hr@ora-01", "oracle"), http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)

	// A ticket outlives no console session.
	tk = issue(bobC, `{"account":"app_ro","asset":"pg-prod","mode":"sql"}`)
	expect(t, bobC.do(http.MethodPost, "/api/v1/auth/logout", ""), http.StatusNoContent, "")
	expect(t, open(tk.Ticket, "bob#app_ro@pg-prod", "postgresql"), http.StatusUnauthorized, gatewayapi.CodeUnauthenticated)
}
