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
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestWebAssets covers web interfaces as assets (ADR-0125): their
// settings, the tickets of mode web decided for the protocol web, the
// grant the gateway gets, and the certificate's key trusted on first use.
func TestWebAssets(t *testing.T) {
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

	// The platform web, with its default settings.
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pve-01","address":"10.0.0.10","platform":"web","protocols":[{"name":"web","port":8006}]}`)
	expect(t, rec, http.StatusCreated, "")
	pve := decode[apigen.Asset](t, rec)
	if pve.Web == nil || *pve.Web.Scheme != "https" || *pve.Web.Path != "/" || *pve.Web.LoginMode != "form" {
		t.Fatalf("default web settings: %+v", pve.Web)
	}
	// Settings are validated, and refused for an asset without the web
	// protocol.
	for _, body := range []string{
		`{"web":{"scheme":"ftp"}}`,
		`{"web":{"path":"relative"}}`,
		`{"web":{"path":"/a#b"}}`,
		`{"web":{"login_mode":"auto"}}`,
	} {
		expect(t, alice.do(http.MethodPatch, base+"/assets/"+pve.Id.String(), body), http.StatusBadRequest, "")
	}
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"srv","address":"10.0.0.11","platform":"linux","web":{"path":"/"}}`), http.StatusBadRequest, "")
	rec = alice.do(http.MethodPatch, base+"/assets/"+pve.Id.String(),
		`{"web":{"scheme":"https","path":"/?console=x","login_mode":"form","username_selector":"#user","password_selector":"#pass"}}`)
	expect(t, rec, http.StatusOK, "")
	if w := decode[apigen.Asset](t, rec).Web; w == nil || *w.Path != "/?console=x" || w.UsernameSelector == nil || *w.UsernameSelector != "#user" {
		t.Fatalf("updated web settings: %+v", w)
	}
	// A Linux host offers its web interface beside SSH.
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"nas","address":"10.0.0.12","platform":"linux","protocols":[{"name":"ssh","port":22},{"name":"web","port":5001}],"web":{"login_mode":"basic"}}`),
		http.StatusCreated, "")

	rec = alice.do(http.MethodPost, base+"/assets/"+pve.Id.String()+"/accounts", `{"username":"root@pam","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "pve password"}); err != nil {
		t.Fatal(err)
	}
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	tickets := base + "/terminal-tickets"
	ticket := func() string {
		rec := bobC.do(http.MethodPost, tickets, `{"account":"root@pam","asset":"pve-01","mode":"web"}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}

	// Decided for the protocol web, with connect.
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"root@pam","asset":"pve-01","mode":"web"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"pve","effect":"allow","protocols":["web"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+pve.Id.String()+`"]}}`),
		http.StatusCreated, "")
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=web", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, `"name":"pve-01"`) || !strings.Contains(body, `"ssh_port":8006`) {
		t.Fatalf("web targets: %s", body)
	}
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"root@pam","asset":"pve-01","mode":"rdp"}`), http.StatusForbidden, "ACCESS_DENIED")
	// Native clients open desktops only.
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"root@pam","asset":"pve-01","mode":"web","client":"native"}`), http.StatusBadRequest, "")

	// A gateway without a browser service is refused the ticket.
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket(), EnforcesActions: true, Modes: true, Desktops: true}),
		http.StatusConflict, "GATEWAY_OUTDATED")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket(), EnforcesActions: true, Modes: true, Desktops: true, WebSessions: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Mode != connect.ModeWeb || g.Port != 8006 || g.Username != "root@pam" || g.Credential.Token == "" || g.Web == nil ||
		g.Web.Scheme != "https" || g.Web.Path != "/?console=x" || g.Web.Login.Mode != "form" || g.Web.Login.UsernameSelector != "#user" ||
		g.Web.Certificate != "" {
		t.Fatalf("grant: %+v web %+v", g, g.Web)
	}
	var protocol string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT protocol FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&protocol)
	}); err != nil || protocol != "web" {
		t.Fatalf("connection protocol %q %v", protocol, err)
	}

	// The certificate's key: trusted on first use, then required.
	post := func(id uuid.UUID, fp string) int {
		return gw.post("/connections/"+id.String()+"/web-certificate", gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: fp}).Code
	}
	fp1 := strings.TrimSuffix(strings.Repeat("ab:", 32), ":")
	fp2 := strings.TrimSuffix(strings.Repeat("cd:", 32), ":")
	if c := post(g.ID, fp1); c != http.StatusNoContent {
		t.Fatalf("first key: %d", c)
	}
	asset := func() apigen.Asset {
		rec := alice.do(http.MethodGet, base+"/assets/"+pve.Id.String(), "")
		expect(t, rec, http.StatusOK, "")
		return decode[apigen.Asset](t, rec)
	}
	if got := asset().WebCertificateFingerprint; got == nil || *got != "SHA256:"+fp1 {
		t.Fatalf("trusted key %v", got)
	}
	g2 := decode[gatewayapi.Grant](t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket(), EnforcesActions: true, Modes: true, Desktops: true, WebSessions: true}))
	if g2.Web == nil || g2.Web.Certificate != fp1 {
		t.Fatalf("grant without the trusted key: %+v", g2.Web)
	}
	if c := post(g2.ID, fp2); c != http.StatusConflict {
		t.Fatalf("another key: %d", c)
	}
	var status, reason string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT status, reason FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g2.ID).Scan(&status, &reason)
	}); err != nil || status != "failed" || reason != "web_certificate_mismatch" {
		t.Fatalf("mismatch: %q %q %v", status, reason, err)
	}
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+pve.Id.String(), `{"forget_web_certificate":true}`), http.StatusOK, "")
	if got := asset().WebCertificateFingerprint; got != nil {
		t.Fatalf("forgotten key %v", *got)
	}
	// Not for a desktop of rdp's column.
	if c := gw.post("/connections/"+g.ID.String()+"/rdp-certificate", gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: fp1}).Code; c != http.StatusConflict {
		t.Fatalf("rdp certificate on a web connection: %d", c)
	}
}
