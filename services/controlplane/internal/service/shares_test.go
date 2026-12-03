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

// TestShares covers session sharing (ADR-0037): only the connection's user
// invites, an exact member; the invitee joins once through the gateway
// that holds the connection; control only when granted and allowed by the
// invitee's own access; revocation; attribution of typed commands; audit.
func TestShares(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	a.user(acme.ID, "dave", "")
	aliceS, bobS, carolS, daveS := a.login("alice"), a.login("bob"), a.login("carol"), a.login("dave")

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

	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	shares := base + "/connections/" + g.ID.String() + "/shares"
	expect(t, bobS.do(http.MethodPost, shares, `{"username":"carol"}`), http.StatusConflict, "CONNECTION_ENDED")
	expect(t, gw.post("/connections/"+g.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// The owner's open connections.
	rec = bobS.do(http.MethodGet, base+"/my-connections", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), g.ID.String()) {
		t.Fatalf("my connections: %s", rec.Body.String())
	}

	// Only the owner invites, an exact other member, once.
	expect(t, carolS.do(http.MethodPost, shares, `{"username":"dave"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobS.do(http.MethodPost, shares, `{"username":"bob"}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, shares, `{"username":"nobody"}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, shares, `{"username":"carol","expires_in_minutes":481}`), http.StatusBadRequest, "")
	rec = bobS.do(http.MethodPost, shares, `{"username":"Carol"}`)
	expect(t, rec, http.StatusCreated, "")
	sh := decode[struct {
		ID     uuid.UUID `json:"id"`
		Mode   string    `json:"mode"`
		User   string    `json:"username"`
		Expiry time.Time `json:"expires_at"`
	}](t, rec)
	if sh.Mode != "observe" || sh.User != "carol" || time.Until(sh.Expiry) > time.Hour+time.Minute {
		t.Fatalf("share: %+v", sh)
	}
	expect(t, bobS.do(http.MethodPost, shares, `{"username":"carol"}`), http.StatusConflict, "SHARE_EXISTS")
	if rec := carolS.do(http.MethodGet, base+"/my-shares", ""); !strings.Contains(rec.Body.String(), sh.ID.String()) {
		t.Fatalf("my shares: %s", rec.Body.String())
	}
	if rec := daveS.do(http.MethodGet, base+"/my-shares", ""); strings.Contains(rec.Body.String(), sh.ID.String()) {
		t.Fatalf("someone else's shares: %s", rec.Body.String())
	}
	expect(t, carolS.do(http.MethodGet, shares, ""), http.StatusNotFound, "")
	expect(t, aliceS.do(http.MethodGet, shares, ""), http.StatusOK, "")

	// Only the invitee asks for a ticket; only the gateway that holds the
	// connection redeems it, once.
	tickets := base + "/shares/" + sh.ID.String() + "/tickets"
	expect(t, daveS.do(http.MethodPost, tickets, ""), http.StatusNotFound, "")
	issue := func() string {
		t.Helper()
		rec := carolS.do(http.MethodPost, tickets, "")
		expect(t, rec, http.StatusCreated, "")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
		}
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	expect(t, other.post("/shares", gatewayapi.ShareRequest{Ticket: issue()}), http.StatusConflict, gatewayapi.CodeConnectionElsewhere)
	tk := issue()
	rec = gw.post("/shares", gatewayapi.ShareRequest{Ticket: tk})
	expect(t, rec, http.StatusOK, "")
	j := decode[gatewayapi.ShareJoin](t, rec)
	if j.ConnectionID != g.ID || j.Mode != "observe" || j.UserID != carol.ID || j.Username != "carol" {
		t.Fatalf("join: %+v", j)
	}
	expect(t, gw.post("/shares", gatewayapi.ShareRequest{Ticket: tk}), http.StatusUnauthorized, "UNAUTHENTICATED")
	beat := func(id uuid.UUID) gatewayapi.ShareHeartbeatResponse {
		t.Helper()
		rec := gw.post("/shares/"+id.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.ShareHeartbeatResponse](t, rec)
	}
	if b := beat(j.ID); !b.Continue || b.Mode != "observe" {
		t.Fatalf("heartbeat: %+v", b)
	}

	// Control: granted by the owner only, effective only while the
	// invitee's own access allows connecting.
	patch := base + "/shares/" + sh.ID.String()
	expect(t, carolS.do(http.MethodPatch, patch, `{"mode":"control"}`), http.StatusNotFound, "")
	expect(t, bobS.do(http.MethodPatch, patch, `{"mode":"control"}`), http.StatusOK, "")
	if b := beat(j.ID); !b.Continue || b.Mode != "observe" || !b.ControlRefused {
		t.Fatalf("control without access: %+v", b)
	}
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"carol","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+carol.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	if b := beat(j.ID); !b.Continue || b.Mode != "control" || b.ControlRefused {
		t.Fatalf("control: %+v", b)
	}

	// What the invitee typed is attributed to them; nobody else can be.
	now := time.Now()
	expect(t, gw.post("/connections/"+g.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "terminal", Command: "uptime", StartedAt: now, TypedBy: []uuid.UUID{carol.ID}}}}),
		http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+g.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "terminal", Command: "id", StartedAt: now, TypedBy: []uuid.UUID{uuid.New()}}}}),
		http.StatusBadRequest, "")
	rec = aliceS.do(http.MethodGet, base+"/connections/"+g.ID.String()+"/commands", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"typed_by":["`+carol.ID.String()+`"]`) {
		t.Fatalf("commands: %s", rec.Body.String())
	}
	// The history names the invitee, and finds the line under their name.
	rec = aliceS.do(http.MethodGet, base+"/commands?user=carol", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"typed_by":[{"id":"`+carol.ID.String()+`","username":"carol"}]`) ||
		!strings.Contains(rec.Body.String(), `"username":"bob"`) {
		t.Fatalf("history: %s", rec.Body.String())
	}
	rec = aliceS.do(http.MethodGet, base+"/commands/export", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), ",uptime,accepted,,bob,bob,carol,") {
		t.Fatalf("export: %s", rec.Body.String())
	}

	// Revoked: the join stops at its next heartbeat; ends are recorded once.
	expect(t, daveS.do(http.MethodPost, patch+"/revoke", ""), http.StatusNotFound, "")
	expect(t, bobS.do(http.MethodPost, patch+"/revoke", ""), http.StatusOK, "")
	expect(t, bobS.do(http.MethodPost, patch+"/revoke", ""), http.StatusOK, "")
	if b := beat(j.ID); b.Continue || b.Reason != "share_revoked" {
		t.Fatalf("revoked heartbeat: %+v", b)
	}
	expect(t, carolS.do(http.MethodPost, tickets, ""), http.StatusConflict, "SHARE_ENDED")
	for range 2 {
		expect(t, gw.post("/shares/"+j.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "share_revoked"}),
			http.StatusNoContent, "")
	}
	expect(t, bobS.do(http.MethodPatch, patch, `{"mode":"observe"}`), http.StatusConflict, "SHARE_ENDED")

	// A new invitation after a revocation; an administrator may revoke it.
	rec = bobS.do(http.MethodPost, shares, `{"username":"carol","mode":"control","expires_in_minutes":5}`)
	expect(t, rec, http.StatusCreated, "")
	second := decodeID(t, rec.Body.String())
	expect(t, aliceS.do(http.MethodPost, base+"/shares/"+second.String()+"/revoke", ""), http.StatusOK, "")

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range recs {
		e := string(r.Envelope)
		for _, s := range []string{connect.ShareInvited, connect.ShareJoined, connect.ShareLeft, connect.ShareControlGranted,
			connect.ShareRevoked, connect.SessionCommand} {
			if strings.Contains(e, `"`+s+`"`) {
				count[s]++
			}
		}
	}
	if count[connect.ShareInvited] != 2 || count[connect.ShareJoined] != 1 || count[connect.ShareLeft] != 1 ||
		count[connect.ShareControlGranted] != 1 || count[connect.ShareRevoked] != 2 || count[connect.SessionCommand] != 1 {
		t.Fatalf("audited: %v", count)
	}
}
