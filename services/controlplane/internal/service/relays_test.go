// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/relaylink"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

const relayEntry = "spiffe://bastionos/entry/entry-0"

// TestRelays covers access relays (ADR-0043): who declares and reads them,
// what the entry is told to dial, the links and the key mismatch it
// reports, and that only the entry may ask.
func TestRelays(t *testing.T) {
	a := newTestAPI(t)
	a.remoteGateways()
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
	a.user(acme.ID, "bob", "")
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, bob, zed := a.login("alice"), a.login("bob"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()
	const key, other = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8", "SHA256:AAAAg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"
	const spareKey = "SHA256:BBBBg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"

	// What is not an address or a fingerprint is refused.
	for _, body := range []string{
		`{"name":"paris","address":"relay.example.com","host_key":"` + key + `"}`,
		`{"name":"paris","address":"relay.example.com:0","host_key":"` + key + `"}`,
		`{"name":"paris","address":"http://relay.example.com:7443","host_key":"` + key + `"}`,
		`{"name":"paris","address":"relay example.com:7443","host_key":"` + key + `"}`,
		`{"name":"paris","address":"relay.example.com:7443","host_key":"ssh-ed25519 AAAA"}`,
		`{"name":"paris","address":"relay.example.com:7443","host_key":"MD5:00:11"}`,
		`{"name":"paris","address":"relay.example.com:7443"}`,
	} {
		if rec := alice.do(http.MethodPost, base+"/relays", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	rec := alice.do(http.MethodPost, base+"/relays", `{"name":"paris","description":"DMZ","address":"relay.example.com:7443","host_key":"`+key+`"}`)
	expect(t, rec, http.StatusCreated, "")
	id := decodeID(t, rec.Body.String())
	if b := rec.Body.String(); !strings.Contains(b, `"connected":false`) || !strings.Contains(b, `"links":[]`) || strings.Contains(b, "key_mismatch_at") {
		t.Fatalf("created: %s", b)
	}
	expect(t, alice.do(http.MethodPost, base+"/relays", `{"name":"PARIS","address":"[2001:db8::1]:7443","host_key":"`+key+`"}`),
		http.StatusConflict, "RELAY_NAME_TAKEN")
	// A relay's key belongs to one relay of the installation, whatever
	// the organization: the entry tells relays apart by their key.
	expect(t, alice.do(http.MethodPost, base+"/relays", `{"name":"spare","address":"[2001:db8::1]:7443","host_key":"`+key+`"}`),
		http.StatusConflict, "RELAY_KEY_TAKEN")
	expect(t, zed.do(http.MethodPost, "/api/v1/orgs/"+beta.ID.String()+"/relays", `{"name":"paris","address":"relay.example.com:7443","host_key":"`+key+`"}`),
		http.StatusConflict, "RELAY_KEY_TAKEN")
	rec = alice.do(http.MethodPost, base+"/relays", `{"name":"spare","address":"[2001:db8::1]:7443","host_key":"`+spareKey+`"}`)
	expect(t, rec, http.StatusCreated, "")
	spare := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPatch, base+"/relays/"+spare.String(), `{"host_key":"`+key+`"}`), http.StatusConflict, "RELAY_KEY_TAKEN")

	// A member without a role reads none, and another organization's
	// administrator sees and changes none.
	expect(t, bob.do(http.MethodGet, base+"/relays", ""), http.StatusForbidden, "")
	expect(t, bob.do(http.MethodGet, base+"/relays/"+id.String(), ""), http.StatusForbidden, "")
	expect(t, bob.do(http.MethodPatch, base+"/relays/"+id.String(), `{"status":"disabled"}`), http.StatusForbidden, "")
	expect(t, bob.do(http.MethodDelete, base+"/relays/"+id.String(), ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, base+"/relays", ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodPost, base+"/relays", `{"name":"x","address":"192.0.2.1:7443","host_key":"`+key+`"}`), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/relays/"+id.String(), ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodPatch, "/api/v1/orgs/"+beta.ID.String()+"/relays/"+id.String(), `{"status":"disabled"}`), http.StatusNotFound, "")

	inv := inventory.New(a.db)
	peer := relayEntry
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Relays: inv, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	entry := &gatewayClient{t: t, mux: mux, instance: "entry-0"}
	sync := func(c *gatewayClient, states ...gatewayapi.RelayState) []gatewayapi.RelayTarget {
		t.Helper()
		rec := c.post("/relays/sync", gatewayapi.RelaysSyncRequest{Relays: states})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.RelaysSyncResponse](t, rec).Relays
	}
	// Only the entry asks: a gateway is refused, and the entry is refused
	// what the gateways ask.
	peer = sshGateway
	expect(t, entry.post("/relays/sync", gatewayapi.RelaysSyncRequest{}), http.StatusForbidden, "FORBIDDEN")
	peer = relayEntry
	expect(t, entry.post("/login", gatewayapi.LoginRequest{Username: "alice", Password: "password of alice", ClientAddress: "192.0.2.10"}),
		http.StatusForbidden, "FORBIDDEN")
	expect(t, entry.post("/connectors/seen", gatewayapi.ConnectorsSeenRequest{}), http.StatusForbidden, "FORBIDDEN")

	// An inside account does not sign in through a relay (see
	// TestRelaySignIn), nor uses the console through one (see
	// TestRelayWebAccess).
	peer = sshGateway
	expect(t, entry.post("/login", gatewayapi.LoginRequest{Username: "alice", Password: "password of alice", ClientAddress: "192.0.2.10",
		RelayID: id.String()}), http.StatusUnauthorized, "INVALID_CREDENTIALS")
	expect(t, entry.post("/login", gatewayapi.LoginRequest{Username: "alice", Password: "password of alice", ClientAddress: "192.0.2.10"}),
		http.StatusOK, "")
	peer = relayEntry
	for path, want := range map[string]int{"/api/v1/auth/session": http.StatusUnauthorized, base + "/relays": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(relaylink.EntryHeader, id.String())
		req.AddCookie(alice.cookie)
		rec := httptest.NewRecorder()
		a.mux.ServeHTTP(rec, req)
		expect(t, rec, want, "")
	}

	// The entry is told both relays, with the only key to accept.
	targets := sync(entry)
	if len(targets) != 2 || targets[0].ID != id || targets[0].OrgID != acme.ID || targets[0].Name != "paris" ||
		targets[0].Address != "relay.example.com:7443" || targets[0].HostKey != key || targets[1].Address != "[2001:db8::1]:7443" {
		t.Fatalf("targets: %+v", targets)
	}
	// It holds a link, and a second replica too.
	sync(entry, gatewayapi.RelayState{ID: id, Connected: true, Connections: 3}, gatewayapi.RelayState{ID: spare},
		gatewayapi.RelayState{ID: uuid.New(), Connected: true})
	second := &gatewayClient{t: t, mux: mux, instance: "entry-1"}
	sync(second, gatewayapi.RelayState{ID: id, Connected: true, Connections: 2})
	b := alice.do(http.MethodGet, base+"/relays?q=EXAMPLE", "").Body.String()
	if !strings.Contains(b, `"connected":true`) || !strings.Contains(b, `"connections":5`) || !strings.Contains(b, `"instance":"entry-0"`) ||
		!strings.Contains(b, `"instance":"entry-1"`) || strings.Contains(b, "spare") {
		t.Fatalf("relays: %s", b)
	}
	if b := alice.do(http.MethodGet, base+"/relays/"+spare.String(), "").Body.String(); !strings.Contains(b, `"connected":false`) {
		t.Fatalf("spare: %s", b)
	}
	// A replica that lost its link says so.
	sync(second, gatewayapi.RelayState{ID: id})
	if b := alice.do(http.MethodGet, base+"/relays/"+id.String(), "").Body.String(); !strings.Contains(b, `"connections":3`) ||
		strings.Contains(b, "entry-1") {
		t.Fatalf("after a lost link: %s", b)
	}

	// Another key at the address: shown, and audited once.
	sync(entry, gatewayapi.RelayState{ID: id, KeyMismatch: true})
	sync(entry, gatewayapi.RelayState{ID: id, KeyMismatch: true})
	if b := alice.do(http.MethodGet, base+"/relays/"+id.String(), "").Body.String(); !strings.Contains(b, `"key_mismatch_at":"`) ||
		!strings.Contains(b, `"connected":false`) {
		t.Fatalf("key mismatch: %s", b)
	}
	// The administrator declares the new key: the mismatch is forgotten.
	rec = alice.do(http.MethodPatch, base+"/relays/"+id.String(), `{"host_key":"`+other+`"}`)
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); strings.Contains(b, "key_mismatch_at") || !strings.Contains(b, other) {
		t.Fatalf("new key: %s", b)
	}
	if targets := sync(entry); targets[0].HostKey != other {
		t.Fatalf("targets after a new key: %+v", targets)
	}
	expect(t, alice.do(http.MethodPatch, base+"/relays/"+id.String(), `{"address":"nowhere"}`), http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPatch, base+"/relays/"+id.String(), `{"name":"spare"}`), http.StatusConflict, "RELAY_NAME_TAKEN")

	// Disabled: no longer dialled, and not shown as connected whatever the
	// entry said last.
	sync(entry, gatewayapi.RelayState{ID: id, Connected: true})
	expect(t, alice.do(http.MethodPatch, base+"/relays/"+id.String(), `{"status":"disabled"}`), http.StatusOK, "")
	if b := alice.do(http.MethodGet, base+"/relays/"+id.String(), "").Body.String(); !strings.Contains(b, `"connected":false`) {
		t.Fatalf("disabled: %s", b)
	}
	if targets := sync(entry, gatewayapi.RelayState{ID: id, Connected: true}); len(targets) != 1 || targets[0].ID != spare {
		t.Fatalf("targets with a disabled relay: %+v", targets)
	}
	expect(t, alice.do(http.MethodPatch, base+"/relays/"+id.String(), `{"status":"active"}`), http.StatusOK, "")
	if b := alice.do(http.MethodGet, base+"/relays/"+id.String(), "").Body.String(); !strings.Contains(b, `"connected":false`) {
		t.Fatalf("enabled again, before any link: %s", b)
	}

	// A disabled organization: none of its relays is dialled.
	disabled := iam.StatusDisabled
	if _, err := a.iam.UpdateOrganization(ctx, acme.ID, iam.OrganizationUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if targets := sync(entry); len(targets) != 0 {
		t.Fatalf("targets of a disabled organization: %+v", targets)
	}
	active := iam.StatusActive
	if _, err := a.iam.UpdateOrganization(ctx, acme.ID, iam.OrganizationUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}

	expect(t, alice.do(http.MethodDelete, base+"/relays/"+spare.String(), ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodGet, base+"/relays/"+spare.String(), ""), http.StatusNotFound, "")
	if targets := sync(entry); len(targets) != 1 || targets[0].ID != id {
		t.Fatalf("targets after a deletion: %+v", targets)
	}

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	count := func(action string) int {
		n := 0
		for _, r := range recs {
			e := string(r.Envelope)
			if strings.Contains(e, `"resource":"relay"`) && strings.Contains(e, `"action":"`+action+`"`) {
				n++
			}
		}
		return n
	}
	for _, want := range []string{"create", "update", "delete"} {
		if count(want) == 0 {
			t.Errorf("no audit event for relay %s", want)
		}
	}
	// The refused sign-in through a relay is in the audit chain, with the
	// relay and the name typed, never the password.
	sys, _, err := audit.List(ctx, a.db, store.SystemOrgID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(sys, func(r audit.Record) bool {
		e := string(r.Envelope)
		return strings.Contains(e, "not_external") && strings.Contains(e, id.String()) && strings.Contains(e, "alice") &&
			!strings.Contains(e, "password of alice")
	}) {
		t.Error("no audit event for the sign-in refused through a relay")
	}
	if n := count("host_key.refused"); n != 1 {
		t.Errorf("key mismatch audited %d times, want once", n)
	}
	if !slices.ContainsFunc(recs, func(r audit.Record) bool {
		e := string(r.Envelope)
		return strings.Contains(e, "host_key.refused") && strings.Contains(e, "entry-0")
	}) {
		t.Error("the key mismatch does not name the entry replica")
	}
}
