// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestConnectors covers site connectors (ADR-0042): the token shown once
// and replaced, the host key trusted on first use, the grant that names
// the connector for a gateway that serves connectors, refusals, the links
// a gateway reports and those it is told to drop, and what cannot be
// deleted while it is used.
func TestConnectors(t *testing.T) {
	a := newTestAPI(t)
	a.remoteGateways()
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)

	rec := alice.do(http.MethodPost, base+"/connectors", `{"name":"site-lyon","description":"customer site"}`)
	expect(t, rec, http.StatusCreated, "")
	created := decode[struct {
		Connector struct {
			ID        uuid.UUID `json:"id"`
			Connected bool      `json:"connected"`
		} `json:"connector"`
		Token string `json:"token"`
	}](t, rec)
	id, token := created.Connector.ID, created.Token
	if !strings.HasPrefix(token, inventory.ConnectorTokenPrefix) || created.Connector.Connected {
		t.Fatalf("created: %s", rec.Body.String())
	}
	expect(t, alice.do(http.MethodPost, base+"/connectors", `{"name":"SITE-LYON"}`), http.StatusConflict, "CONNECTOR_NAME_TAKEN")
	// The token is shown once: no read gives it back, nor its hash.
	if b := alice.do(http.MethodGet, base+"/connectors/"+id.String(), "").Body.String(); strings.Contains(b, "token") {
		t.Fatalf("connector: %s", b)
	}
	bobAPI := a.login("bob")
	expect(t, bobAPI.do(http.MethodGet, base+"/connectors", ""), http.StatusForbidden, "")
	expect(t, bobAPI.do(http.MethodPost, base+"/connectors/"+id.String()+"/token", ""), http.StatusForbidden, "")

	// A zone is reached through a jump account or a connector, not both
	// and not neither.
	jumpHost := decodeID(t, alice.do(http.MethodPost, base+"/assets",
		`{"name":"jump-01","address":"192.0.2.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`).Body.String())
	jrec := alice.do(http.MethodPost, base+"/assets/"+jumpHost.String()+"/accounts", `{"username":"tunnel","credential_type":"password"}`)
	expect(t, jrec, http.StatusCreated, "")
	jump := decodeID(t, jrec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"lyon"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"lyon","jump_account_id":"`+jump.String()+`","connector_id":"`+id.String()+`"}`),
		http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, alice.do(http.MethodPost, base+"/zones", `{"name":"lyon","connector_id":"`+uuid.NewString()+`"}`), http.StatusNotFound, "")
	rec = alice.do(http.MethodPost, base+"/zones", `{"name":"lyon","connector_id":"`+id.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	zone := decodeID(t, rec.Body.String())
	if b := rec.Body.String(); !strings.Contains(b, `"connector_name":"site-lyon"`) || strings.Contains(b, "jump_") {
		t.Fatalf("zone: %s", b)
	}
	// From a connector to a jump account and back.
	rec = alice.do(http.MethodPatch, base+"/zones/"+zone.String(), `{"jump_account_id":"`+jump.String()+`"}`)
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"jump_username":"tunnel"`) || strings.Contains(b, "connector_") {
		t.Fatalf("zone with a jump: %s", b)
	}
	expect(t, alice.do(http.MethodPatch, base+"/zones/"+zone.String(), `{"connector_id":"`+id.String()+`"}`), http.StatusOK, "")

	rec = alice.do(http.MethodPost, base+"/assets",
		`{"name":"web-01","address":"10.20.0.5","platform":"linux","protocols":[{"name":"ssh","port":22}],"zone_id":"`+zone.String()+`"}`)
	expect(t, rec, http.StatusCreated, "")
	web := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "password of root"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Connectors: inv, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	session := decode[gatewayapi.SessionResponse](t, rec).Session
	open := func(connectors bool) *gatewayapiResult {
		t.Helper()
		rec := gw.post("/connections", gatewayapi.ConnectionRequest{Session: session, Account: "root", Asset: "web-01", Protocol: "ssh",
			ClientAddress: "192.0.2.10", EnforcesActions: true, Jumps: true, Connectors: connectors})
		return &gatewayapiResult{rec.Code, rec.Body.String()}
	}
	if r := open(false); r.code != http.StatusForbidden || !strings.Contains(r.body, "connector_unsupported") {
		t.Fatalf("a gateway without connectors: %d %s", r.code, r.body)
	}
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: session, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10", EnforcesActions: true, Jumps: true, Connectors: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Connector == nil || g.Connector.ID != id || g.Connector.Name != "site-lyon" || g.Jump != nil || g.Address != "10.20.0.5" {
		t.Fatalf("grant: %+v %+v", g, g.Connector)
	}
	var recorded *uuid.UUID
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT connector_id FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&recorded)
	}); err != nil || recorded == nil || *recorded != id {
		t.Fatalf("connection's connector: %v %v", recorded, err)
	}

	// A link: the token names the connector, and its first host key is
	// trusted, then required.
	expect(t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: "bcn_nothing"}), http.StatusUnauthorized, "CONNECTOR_TOKEN")
	// A wrong secret; the token itself may end with "AA" (1 in 4096).
	wrong := "AA"
	if strings.HasSuffix(token, wrong) {
		wrong = "BB"
	}
	expect(t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token[:len(token)-2] + wrong}), http.StatusUnauthorized, "CONNECTOR_TOKEN")
	rec = gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token})
	expect(t, rec, http.StatusOK, "")
	link := decode[gatewayapi.ConnectorLink](t, rec)
	if link.ID != id || link.OrgID != acme.ID || link.Name != "site-lyon" || link.TokenVersion != 1 || link.HostKey != "" {
		t.Fatalf("link: %+v", link)
	}
	key := func() string {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	first, other := key(), key()
	trust := func(k string) *gatewayapiResult {
		rec := gw.post("/connectors/host-key", gatewayapi.ConnectorHostKeyRequest{OrgID: acme.ID, ID: id, Key: k, Address: "203.0.113.7"})
		return &gatewayapiResult{rec.Code, rec.Body.String()}
	}
	if r := trust(first); r.code != http.StatusNoContent {
		t.Fatalf("first key: %d %s", r.code, r.body)
	}
	if r := trust(first); r.code != http.StatusNoContent {
		t.Fatalf("same key: %d %s", r.code, r.body)
	}
	if r := trust(other); r.code != http.StatusConflict || !strings.Contains(r.body, "HOST_KEY_MISMATCH") {
		t.Fatalf("a stolen token from another machine: %d %s", r.code, r.body)
	}
	if link := decode[gatewayapi.ConnectorLink](t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token})); link.HostKey != first {
		t.Fatalf("trusted key: %+v", link)
	}
	if b := alice.do(http.MethodGet, base+"/connectors/"+id.String(), "").Body.String(); !strings.Contains(b, `"host_key_fingerprint":"SHA256:`) {
		t.Fatalf("fingerprint: %s", b)
	}

	// The gateway reports its links: the connector shows as connected.
	seen := func(version int) []gatewayapi.ConnectorSeen {
		t.Helper()
		rec := gw.post("/connectors/seen", gatewayapi.ConnectorsSeenRequest{Links: []gatewayapi.ConnectorSeen{
			{OrgID: acme.ID, ID: id, TokenVersion: version, Address: "203.0.113.7"}}})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.ConnectorsSeenResponse](t, rec).Drop
	}
	if drop := seen(1); len(drop) != 0 {
		t.Fatalf("drop: %+v", drop)
	}
	if b := alice.do(http.MethodGet, base+"/connectors?q=lyon", "").Body.String(); !strings.Contains(b, `"connected":true`) ||
		!strings.Contains(b, `"seen_address":"203.0.113.7"`) || !strings.Contains(b, `"zones":1`) {
		t.Fatalf("connectors: %s", b)
	}

	// A new token: the previous one is refused and its links are dropped.
	rec = alice.do(http.MethodPost, base+"/connectors/"+id.String()+"/token", "")
	expect(t, rec, http.StatusOK, "")
	token2 := decode[struct {
		Token string `json:"token"`
	}](t, rec).Token
	expect(t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token}), http.StatusUnauthorized, "CONNECTOR_TOKEN")
	if drop := seen(1); len(drop) != 1 || drop[0].ID != id || drop[0].TokenVersion != 1 {
		t.Fatalf("drop after a new token: %+v", drop)
	}
	if link := decode[gatewayapi.ConnectorLink](t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token2})); link.TokenVersion != 2 {
		t.Fatalf("link with the new token: %+v", link)
	}
	if drop := seen(2); len(drop) != 0 {
		t.Fatalf("drop: %+v", drop)
	}

	// A reinstalled connector: the administrator clears the trusted key.
	expect(t, alice.do(http.MethodPatch, base+"/connectors/"+id.String(), `{"forget_host_key":true}`), http.StatusOK, "")
	if r := trust(other); r.code != http.StatusNoContent {
		t.Fatalf("key after it was forgotten: %d %s", r.code, r.body)
	}

	// Disabled: no link, no connection.
	expect(t, alice.do(http.MethodPatch, base+"/connectors/"+id.String(), `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, gw.post("/connectors/attach", gatewayapi.ConnectorAttachRequest{Token: token2}), http.StatusUnauthorized, "CONNECTOR_TOKEN")
	if drop := seen(2); len(drop) != 1 {
		t.Fatalf("drop when disabled: %+v", drop)
	}
	if r := open(true); r.code != http.StatusForbidden || !strings.Contains(r.body, "connector_unavailable") {
		t.Fatalf("disabled connector: %d %s", r.code, r.body)
	}
	if b := alice.do(http.MethodGet, base+"/connectors/"+id.String(), "").Body.String(); !strings.Contains(b, `"connected":false`) {
		t.Fatalf("disabled connector shown: %s", b)
	}

	// Used by a zone and by a past connection: it stays.
	expect(t, alice.do(http.MethodDelete, base+"/connectors/"+id.String(), ""), http.StatusConflict, "CONNECTOR_IN_USE")
	rec = alice.do(http.MethodPost, base+"/connectors", `{"name":"spare"}`)
	expect(t, rec, http.StatusCreated, "")
	spare := decode[struct {
		Connector struct {
			ID uuid.UUID `json:"id"`
		} `json:"connector"`
	}](t, rec).Connector.ID
	expect(t, alice.do(http.MethodDelete, base+"/connectors/"+spare.String(), ""), http.StatusNoContent, "")

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"create", "token.replace", "host_key.trusted", "host_key.refused", "update", "delete"} {
		if !slices.ContainsFunc(recs, func(r audit.Record) bool {
			e := string(r.Envelope)
			return strings.Contains(e, `"resource":"connector"`) && strings.Contains(e, `"action":"`+want+`"`)
		}) {
			t.Errorf("no audit event for connector %s", want)
		}
	}
	if !slices.ContainsFunc(recs, func(r audit.Record) bool {
		e := string(r.Envelope)
		return strings.Contains(e, connect.AccessDecision) && strings.Contains(e, `"connector_id":"`+id.String()+`"`)
	}) {
		t.Error("no access decision naming the connector")
	}
}
