// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestTerminalTickets covers the tickets of the web terminal: issued to a
// member with access, redeemed once by a gateway for the session that
// asked (EP-SSH-02).
func TestTerminalTickets(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carolU := a.user(acme.ID, "carol", "")
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, carol, bobC, zed := a.login("alice"), a.login("carol"), a.login("bob"), a.login("zed")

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
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	tickets := base + "/terminal-tickets"
	issue := func(s *session, target string) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, tickets, target)
	}
	redeem := func(ticket string) *httptest.ResponseRecorder {
		return gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: ticket, EnforcesActions: true})
	}

	// Only what the access policies allow, in the caller's organizations.
	expect(t, issue(bobC, `{"account":"root","asset":"WEB-01"}`), http.StatusCreated, "")
	expect(t, issue(bobC, `{"account":"admin","asset":"web-01"}`), http.StatusNotFound, "")
	expect(t, issue(bobC, `{"account":"root"}`), http.StatusBadRequest, "")
	expect(t, issue(carol, `{"account":"root","asset":"web-01"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, issue(zed, `{"account":"root","asset":"web-01"}`), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/terminal-tickets", `{"account":"root","asset":"web-01"}`),
		http.StatusNotFound, "")

	rec = issue(bobC, `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
	}
	tk := decode[struct {
		Ticket          string    `json:"ticket"`
		AccountID       uuid.UUID `json:"account_id"`
		AssetName       string    `json:"asset_name"`
		AccountUsername string    `json:"account_username"`
		ExpiresAt       time.Time `json:"expires_at"`
	}](t, rec)
	if tk.AccountID != root || tk.AssetName != "web-01" || tk.AccountUsername != "root" || time.Until(tk.ExpiresAt) > connect.TicketTTL {
		t.Fatalf("ticket: %+v", tk)
	}

	// Redeemed once by a gateway: the connection is decided for bob.
	rec = redeem(tk.Ticket)
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.AccountID != root || g.OrgID != acme.ID || g.Username != "root" || g.Credential.Token == "" || g.Mode != connect.ModeSSH {
		t.Fatalf("grant: %+v", g)
	}
	var user uuid.UUID
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT user_id FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&user)
	}); err != nil || user != bob.ID {
		t.Fatalf("connection user %v %v", user, err)
	}
	expect(t, redeem(tk.Ticket), http.StatusUnauthorized, "UNAUTHENTICATED") // used
	expect(t, redeem("nonsense"), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, redeem(tk.Ticket[:len(tk.Ticket)-2]+"AA"), http.StatusUnauthorized, "UNAUTHENTICATED")

	// An expired ticket is refused.
	conns.SetNow(func() time.Time { return time.Now().Add(-time.Minute) })
	rec = issue(bobC, `{"account":"root","asset":"web-01"}`)
	conns.SetNow(time.Now)
	expect(t, rec, http.StatusCreated, "")
	expired := decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket
	expect(t, redeem(expired), http.StatusUnauthorized, "UNAUTHENTICATED")

	// A ticket dies with the session that asked for it.
	rec = issue(bobC, `{"account":"root","asset":"web-01"}`)
	late := decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket
	expect(t, bobC.do(http.MethodPost, "/api/v1/auth/logout", ""), http.StatusNoContent, "")
	expect(t, redeem(late), http.StatusUnauthorized, "UNAUTHENTICATED")

	// The policy changed between the ticket and its use: refused, audited.
	bob2 := a.login("bob")
	rec = issue(bob2, `{"account":"root","asset":"web-01"}`)
	again := decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"no","effect":"deny","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, redeem(again), http.StatusForbidden, "ACCESS_DENIED")
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	denials := 0
	for _, r := range recs {
		if strings.Contains(string(r.Envelope), connect.AccessDecision) && strings.Contains(string(r.Envelope), `"allowed":false`) {
			denials++
		}
	}
	if denials != 1 {
		t.Fatalf("audited refusals: %d (the check when issuing is not audited, the decision when redeeming is)", denials)
	}

	// Only the ticket's hash is stored.
	var stored int
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM terminal_tickets WHERE position($1::bytea in token_hash) > 0", []byte(tk.Ticket)).Scan(&stored)
	}); err != nil || stored != 0 {
		t.Fatalf("ticket stored in clear: %d %v", stored, err)
	}

	// Files (mode sftp) need download or upload; a shell needs connect.
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"files","effect":"allow","protocols":["ssh"],"actions":["download"],"subjects":{"users":["`+carolU.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, issue(carol, `{"account":"root","asset":"web-01"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, issue(carol, `{"account":"root","asset":"web-01","mode":"x11"}`), http.StatusBadRequest, "")
	expect(t, issue(a.login("bob"), `{"account":"root","asset":"web-01","mode":"sftp"}`), http.StatusForbidden, "ACCESS_DENIED")
	sftp := func() string {
		rec := issue(carol, `{"account":"root","asset":"web-01","mode":"sftp"}`)
		expect(t, rec, http.StatusCreated, "")
		tk := decode[struct {
			Ticket string `json:"ticket"`
			Mode   string `json:"mode"`
		}](t, rec)
		if tk.Mode != "sftp" {
			t.Fatalf("mode: %q", tk.Mode)
		}
		return tk.Ticket
	}
	// A gateway that does not know modes would open a shell: refused.
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: sftp(), EnforcesActions: true}), http.StatusConflict, "GATEWAY_OUTDATED")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: sftp(), EnforcesActions: true, Modes: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Mode != connect.ModeSFTP || len(g.Actions) != 1 || g.Actions[0] != "download" {
		t.Fatalf("files grant: %+v", g)
	}
}

// TestDesktopTickets covers the tickets of remote desktops (ADR-0067):
// decided for the protocol rdp or vnc, needing connect, and refused to a
// gateway that does not open desktops.
func TestDesktopTickets(t *testing.T) {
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
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"win-01","address":"10.0.0.2","platform":"windows","protocols":[{"name":"rdp","port":3389},{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	win := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+win.String()+"/accounts", `{"username":"Administrator","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	admin := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, admin, inventory.Secret{Password: "desktop password"}); err != nil {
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
	ticket := func(body string) string {
		rec := bobC.do(http.MethodPost, tickets, body)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}

	// SSH access does not open the desktop: the decision is for rdp.
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+win.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"rdp"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"x11"}`), http.StatusBadRequest, "")

	// Files only on rdp: no desktop, which needs connect.
	rec = alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"rdp files","effect":"allow","protocols":["rdp"],"actions":["download"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+win.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	files := decodeID(t, rec.Body.String())
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"rdp"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, alice.do(http.MethodDelete, base+"/access-policies/"+files.String(), ""), http.StatusNoContent, "")

	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"desktop","effect":"allow","protocols":["rdp"],"actions":["connect","upload"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+win.String()+`"]}}`),
		http.StatusCreated, "")
	// The console lists the desktop under rdp, with its port.
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=rdp", "")
	expect(t, rec, http.StatusOK, "")
	if body := rec.Body.String(); !strings.Contains(body, `"name":"win-01"`) || !strings.Contains(body, `"ssh_port":3389`) || !strings.Contains(body, `"Administrator"`) {
		t.Fatalf("rdp targets: %s", body)
	}
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=vnc", "")
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), "win-01") {
		t.Fatalf("vnc targets: %s", rec.Body.String())
	}
	// Allowed on rdp only.
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"vnc"}`), http.StatusForbidden, "ACCESS_DENIED")

	// A native client's ticket (ADR-0109, ADR-0130): desktops, shells and
	// files only, valid 5 minutes, with where the RDP listener is; redeemed
	// as any other.
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"telnet","client":"native"}`), http.StatusBadRequest, "")
	expect(t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"rdp","client":"x"}`), http.StatusBadRequest, "")
	a.srv.RDPPublicPort, a.srv.SSHPublicHost = 13389, "bastion.example"
	rec = bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"rdp","client":"native"}`)
	expect(t, rec, http.StatusCreated, "")
	nt := decode[apigen.TerminalTicket](t, rec)
	if nt.RdpGateway == nil || nt.RdpGateway.Port != 13389 || nt.RdpGateway.Host == nil || *nt.RdpGateway.Host != "bastion.example" ||
		time.Until(nt.ExpiresAt) < 4*time.Minute || len(nt.Ticket) != 64 {
		t.Fatalf("native ticket %+v", nt)
	}
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: nt.Ticket, EnforcesActions: true, Modes: true, Desktops: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.Mode != connect.ModeRDP {
		t.Fatalf("native grant %+v", g)
	}
	if plain := decode[apigen.TerminalTicket](t, bobC.do(http.MethodPost, tickets, `{"account":"Administrator","asset":"win-01","mode":"rdp"}`)); plain.RdpGateway != nil ||
		time.Until(plain.ExpiresAt) > time.Minute {
		t.Fatalf("browser ticket %+v", plain)
	}

	// A gateway that does not open desktops would open a shell.
	tk := ticket(`{"account":"Administrator","asset":"win-01","mode":"rdp"}`)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk, EnforcesActions: true, Modes: true}), http.StatusConflict, "GATEWAY_OUTDATED")

	tk = ticket(`{"account":"Administrator","asset":"win-01","mode":"rdp"}`)
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk, EnforcesActions: true, Modes: true, Desktops: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Mode != connect.ModeRDP || g.Port != 3389 || g.Username != "Administrator" || g.Credential.Token == "" {
		t.Fatalf("grant: %+v", g)
	}
	if len(g.Actions) != 2 || g.Actions[0] != "connect" || g.Actions[1] != "upload" {
		t.Fatalf("actions: %v", g.Actions)
	}
	var protocol string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT protocol FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&protocol)
	}); err != nil || protocol != "rdp" {
		t.Fatalf("connection protocol %q %v", protocol, err)
	}

	// The RDP certificate (ADR-0083): trusted on first use, then required.
	cert := func(id uuid.UUID, fp string) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/rdp-certificate", gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: fp})
	}
	fp1 := strings.TrimSuffix(strings.Repeat("ab:", 32), ":")
	fp2 := strings.TrimSuffix(strings.Repeat("cd:", 32), ":")
	expect(t, cert(g.ID, "AB:"+fp1[3:]), http.StatusConflict, "CONNECTION_STATE") // not the form
	expect(t, cert(g.ID, fp1), http.StatusNoContent, "")
	expect(t, cert(g.ID, fp1), http.StatusNoContent, "")
	asset := func() apigen.Asset {
		rec := alice.do(http.MethodGet, base+"/assets/"+win.String(), "")
		expect(t, rec, http.StatusOK, "")
		return decode[apigen.Asset](t, rec)
	}
	if got := asset().RdpCertificateFingerprint; got == nil || *got != "SHA256:"+fp1 {
		t.Fatalf("trusted certificate %v", got)
	}
	g2 := decode[gatewayapi.Grant](t, gw.post("/terminal", gatewayapi.TerminalRequest{
		Ticket: ticket(`{"account":"Administrator","asset":"win-01","mode":"rdp"}`), EnforcesActions: true, Modes: true, Desktops: true}))
	expect(t, cert(g2.ID, fp2), http.StatusConflict, "CERTIFICATE_MISMATCH")
	var status, reason string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT status, reason FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g2.ID).Scan(&status, &reason)
	}); err != nil || status != "failed" || reason != "rdp_certificate_mismatch" {
		t.Fatalf("mismatch: %q %q %v", status, reason, err)
	}
	// An administrator forgets it once the certificate was renewed: the
	// next desktop trusts the new one.
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+win.String(), `{"forget_rdp_certificate":true}`), http.StatusOK, "")
	if got := asset().RdpCertificateFingerprint; got != nil {
		t.Fatalf("forgotten certificate %v", *got)
	}
	g3 := decode[gatewayapi.Grant](t, gw.post("/terminal", gatewayapi.TerminalRequest{
		Ticket: ticket(`{"account":"Administrator","asset":"win-01","mode":"rdp"}`), EnforcesActions: true, Modes: true, Desktops: true}))
	expect(t, cert(g3.ID, fp2), http.StatusNoContent, "")
	if got := asset().RdpCertificateFingerprint; got == nil || *got != "SHA256:"+fp2 {
		t.Fatalf("certificate trusted again %v", got)
	}
	// Each step is audited.
	events, _, err := audit.List(ctx, a.db, acme.ID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	trusted, forgotten := 0, 0
	for _, r := range events {
		var env audit.Envelope
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Data["resource_id"] != win.String() {
			continue
		}
		switch env.Data["action"] {
		case "rdp_certificate.trusted":
			trusted++
		case "update":
			if fmt.Sprint(env.Data["fields"]) == "[rdp_certificate]" {
				forgotten++
			}
		}
	}
	if trusted != 2 || forgotten != 1 {
		t.Fatalf("audit: %d trusted, %d forgotten", trusted, forgotten)
	}
	// Only for a desktop of rdp: not for an SSH connection.
	expect(t, cert(uuid.New(), fp1), http.StatusConflict, "CONNECTION_STATE")

	// Checks chosen per asset (ADR-0135).
	desktop := func() gatewayapi.Grant {
		return decode[gatewayapi.Grant](t, gw.post("/terminal", gatewayapi.TerminalRequest{
			Ticket: ticket(`{"account":"Administrator","asset":"win-01","mode":"rdp"}`), EnforcesActions: true, Modes: true, Desktops: true}))
	}
	reasonOf := func(id uuid.UUID) string {
		var reason string
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT coalesce(reason, '') FROM connections WHERE org_id = $1 AND id = $2", acme.ID, id).Scan(&reason)
		}); err != nil {
			t.Fatal(err)
		}
		return reason
	}
	patch := func(body string, code int) {
		t.Helper()
		expect(t, alice.do(http.MethodPatch, base+"/assets/"+win.String(), body), code, "")
	}
	// Pinned: nothing pinned refuses; then only the pinned fingerprint.
	patch(`{"rdp_certificate_check":"pinned","forget_rdp_certificate":true}`, http.StatusOK)
	g4 := desktop()
	expect(t, cert(g4.ID, fp1), http.StatusConflict, "CERTIFICATE_MISMATCH")
	if r := reasonOf(g4.ID); r != "rdp_certificate_unpinned" {
		t.Fatalf("unpinned: %q", r)
	}
	patch(`{"rdp_certificate_pin":"SHA256:`+strings.ToUpper(strings.ReplaceAll(fp1, ":", ""))+`"}`, http.StatusOK)
	if got := asset(); got.RdpCertificateFingerprint == nil || *got.RdpCertificateFingerprint != "SHA256:"+fp1 ||
		got.RdpCertificateCheck == nil || *got.RdpCertificateCheck != "pinned" {
		t.Fatalf("pinned asset %+v", got)
	}
	expect(t, cert(desktop().ID, fp1), http.StatusNoContent, "")
	expect(t, cert(desktop().ID, fp2), http.StatusConflict, "CERTIFICATE_MISMATCH")
	patch(`{"rdp_certificate_pin":"12:34"}`, http.StatusBadRequest)
	patch(`{"rdp_certificate_pin":"`+fp1+`","forget_rdp_certificate":true}`, http.StatusBadRequest)
	patch(`{"rdp_certificate_check":"never"}`, http.StatusBadRequest)
	patch(`{"rdp_certificate_ca":"not a certificate"}`, http.StatusBadRequest)

	// Authority: a chain to the asset's authority for its name; a renewed
	// certificate is followed, another authority or name refused.
	ca, caPEM := testCA(t, "Acme RDP CA")
	other, _ := testCA(t, "Other CA")
	leaf1, leaf2 := ca.leaf(t, "win-01.acme.test"), ca.leaf(t, "win-01.acme.test")
	body, _ := json.Marshal(map[string]string{"rdp_certificate_check": "authority", "rdp_certificate_ca": caPEM, "rdp_certificate_name": "WIN-01.acme.test"})
	patch(string(body), http.StatusOK)
	if got := asset(); got.RdpCertificateName == nil || *got.RdpCertificateName != "win-01.acme.test" || got.RdpCertificateCa == nil {
		t.Fatalf("authority asset %+v", got)
	}
	chained := func(id uuid.UUID, chain ...[]byte) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/rdp-certificate",
			gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: derFingerprint(chain[0]), Chain: chain})
	}
	expect(t, chained(desktop().ID, leaf1), http.StatusNoContent, "")
	expect(t, chained(desktop().ID, leaf2), http.StatusNoContent, "") // renewed
	if got := asset().RdpCertificateFingerprint; got == nil || *got != "SHA256:"+derFingerprint(leaf2) {
		t.Fatalf("renewed certificate %v", got)
	}
	g5 := desktop()
	expect(t, chained(g5.ID, other.leaf(t, "win-01.acme.test")), http.StatusConflict, "CERTIFICATE_MISMATCH")
	if r := reasonOf(g5.ID); r != "rdp_certificate_untrusted" {
		t.Fatalf("untrusted: %q", r)
	}
	expect(t, chained(desktop().ID, ca.leaf(t, "other.acme.test")), http.StatusConflict, "CERTIFICATE_MISMATCH")
	// The fingerprint must be the chain's.
	expect(t, gw.post("/connections/"+desktop().ID.String()+"/rdp-certificate",
		gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: fp1, Chain: [][]byte{leaf1}}), http.StatusConflict, "CERTIFICATE_MISMATCH")
}

// testAuthority is a certificate authority of a test.
type testAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func testCA(t *testing.T, name string) (testAuthority, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testAuthority{cert: c, key: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (ca testAuthority) leaf(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		// Windows' Remote Desktop Authentication usage, not serverAuth.
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func derFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	fp, _ := inventory.NormalizeRDPFingerprint(hex.EncodeToString(sum[:]))
	return fp
}
