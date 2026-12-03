// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

type connectionBody struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	AssetName   string    `json:"asset_name"`
	Account     string    `json:"account_username"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason"`
	LastSeenAt  *string   `json:"last_seen_at"`
	Termination *struct {
		RequestedAt string    `json:"requested_at"`
		RequestedBy uuid.UUID `json:"requested_by"`
		Reason      string    `json:"reason"`
	} `json:"termination"`
}

type connectionPage struct {
	Items      []connectionBody `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// TestTerminateConnections covers the connection history and an
// administrator's termination, through the gateway's heartbeat (EP-SSH-05).
func TestTerminateConnections(t *testing.T) {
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
	aliceU := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, eve, bobC, zed := a.login("alice"), a.login("eve"), a.login("bob"), a.login("zed")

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
	peer := sshGateway
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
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
	state := func(id uuid.UUID, op string, body gatewayapi.StateRequest) *httptest.ResponseRecorder {
		body.OrgID = acme.ID
		return gw.post("/connections/"+id.String()+"/"+op, body)
	}
	heartbeat := func(id uuid.UUID) bool {
		t.Helper()
		rec := state(id, "heartbeat", gatewayapi.StateRequest{})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.HeartbeatResponse](t, rec).Terminate
	}

	// An ended connection, then an open one.
	first := open()
	expect(t, state(first, "end", gatewayapi.StateRequest{Reason: "client_disconnected"}), http.StatusNoContent, "")
	id := open()
	expect(t, state(id, "start", gatewayapi.StateRequest{}), http.StatusNoContent, "")
	if heartbeat(id) {
		t.Fatal("terminate before anyone asked")
	}

	// The history: newest first, paged; open ones only on request.
	rec = eve.do(http.MethodGet, base+"/connections", "")
	expect(t, rec, http.StatusOK, "")
	page := decode[connectionPage](t, rec)
	if len(page.Items) != 2 || page.Items[0].ID != id || page.Items[1].ID != first || page.NextCursor != nil {
		t.Fatalf("history: %s", rec.Body)
	}

	// The activity: today holds both, one asset, one user, one open.
	rec = eve.do(http.MethodGet, base+"/connection-activity?days=3&tz=Europe/Paris", "")
	expect(t, rec, http.StatusOK, "")
	act := decode[struct {
		Days []struct {
			Day         string `json:"day"`
			Connections int    `json:"connections"`
			Failed      int    `json:"failed"`
		} `json:"days"`
		TopAssets []struct {
			AssetName   string `json:"asset_name"`
			Connections int    `json:"connections"`
		} `json:"top_assets"`
		Users int `json:"users"`
		Open  int `json:"open"`
	}](t, rec)
	if len(act.Days) != 3 || act.Days[2].Connections != 2 || act.Days[2].Failed != 0 || act.Days[0].Connections != 0 ||
		act.Days[2].Day != time.Now().In(paris(t)).Format(time.DateOnly) ||
		len(act.TopAssets) != 1 || act.TopAssets[0].AssetName != "web-01" || act.TopAssets[0].Connections != 2 || act.Users != 1 || act.Open != 1 {
		t.Fatalf("activity: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, base+"/connection-activity", ""), http.StatusForbidden, "")
	for _, q := range []string{"days=0", "days=32", "tz=Mars/Olympus", "tz=../../etc/passwd", "tz=/etc/localtime"} {
		expect(t, eve.do(http.MethodGet, base+"/connection-activity?"+q, ""), http.StatusBadRequest, "")
	}
	c := page.Items[0]
	if c.Username != "bob" || c.AssetName != "web-01" || c.Account != "root" || c.Status != "active" || c.LastSeenAt == nil ||
		c.Termination != nil {
		t.Fatalf("connection: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, base+"/connections?limit=1", "")
	expect(t, rec, http.StatusOK, "")
	page = decode[connectionPage](t, rec)
	if len(page.Items) != 1 || page.Items[0].ID != id || page.NextCursor == nil {
		t.Fatalf("first page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, base+"/connections?limit=1&cursor="+*page.NextCursor, "")
	expect(t, rec, http.StatusOK, "")
	if page = decode[connectionPage](t, rec); len(page.Items) != 1 || page.Items[0].ID != first || page.NextCursor != nil {
		t.Fatalf("second page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, base+"/connections?open=true", "")
	expect(t, rec, http.StatusOK, "")
	if page = decode[connectionPage](t, rec); len(page.Items) != 1 || page.Items[0].ID != id {
		t.Fatalf("open: %s", rec.Body)
	}
	expect(t, eve.do(http.MethodGet, base+"/connections?cursor=bogus", ""), http.StatusBadRequest, "")
	expect(t, eve.do(http.MethodGet, base+"/connections/"+id.String(), ""), http.StatusOK, "")
	expect(t, eve.do(http.MethodGet, base+"/connections/"+uuid.NewString(), ""), http.StatusNotFound, "")

	// Who may see and terminate: a member without a role may not read, an
	// auditor may not terminate, another organization sees nothing.
	terminate := func(s *session, conn uuid.UUID, reason string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"reason": reason})
		return s.do(http.MethodPost, base+"/connections/"+conn.String()+"/terminate", string(b))
	}
	expect(t, bobC.do(http.MethodGet, base+"/connections", ""), http.StatusForbidden, "")
	expect(t, terminate(eve, id, "incident"), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, base+"/connections", ""), http.StatusNotFound, "")
	expect(t, terminate(zed, id, "incident"), http.StatusNotFound, "")

	// Reasons: required, bounded, no control characters.
	expect(t, terminate(alice, id, ""), http.StatusBadRequest, "")
	expect(t, terminate(alice, id, "   "), http.StatusBadRequest, "")
	expect(t, terminate(alice, id, "line\nbreak"), http.StatusBadRequest, "")
	expect(t, terminate(alice, id, strings.Repeat("x", 501)), http.StatusBadRequest, "")
	expect(t, terminate(alice, uuid.New(), "incident"), http.StatusNotFound, "")
	expect(t, terminate(alice, first, "incident"), http.StatusConflict, "CONNECTION_ENDED")

	// Alice terminates; asking again changes nothing.
	rec = terminate(alice, id, "  Incident #42  ")
	expect(t, rec, http.StatusAccepted, "")
	got := decode[connectionBody](t, rec)
	if got.Termination == nil || got.Termination.RequestedBy != aliceU.ID || got.Termination.Reason != "Incident #42" || got.Status != "active" {
		t.Fatalf("terminated: %s", rec.Body)
	}
	rec = terminate(alice, id, "another reason")
	expect(t, rec, http.StatusAccepted, "")
	if again := decode[connectionBody](t, rec); again.Termination == nil || again.Termination.Reason != "Incident #42" ||
		again.Termination.RequestedAt != got.Termination.RequestedAt {
		t.Fatalf("again: %s", rec.Body)
	}

	// The gateway that holds it learns it at its heartbeat; another
	// instance cannot.
	peer = "spiffe://bastionos/gateway/ssh/gw-1"
	expect(t, state(id, "heartbeat", gatewayapi.StateRequest{}), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway
	if !heartbeat(id) {
		t.Fatal("the gateway was not told to terminate")
	}
	expect(t, state(id, "end", gatewayapi.StateRequest{Reason: connect.ReasonTerminated}), http.StatusNoContent, "")
	expect(t, state(id, "heartbeat", gatewayapi.StateRequest{}), http.StatusConflict, "CONNECTION_STATE")
	expect(t, terminate(alice, id, "incident"), http.StatusConflict, "CONNECTION_ENDED")
	rec = eve.do(http.MethodGet, base+"/connections/"+id.String(), "")
	expect(t, rec, http.StatusOK, "")
	if c := decode[connectionBody](t, rec); c.Status != "closed" || c.Reason != "terminated" || c.Termination == nil {
		t.Fatalf("after the end: %s", rec.Body)
	}

	// One audit event, by Alice, about Bob's session.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		var env audit.Envelope
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema != connect.SessionTerminated {
			continue
		}
		n++
		if env.Actor.ID != aliceU.ID.String() || env.Data["user_id"] != bob.ID.String() ||
			env.Data["username"] != "bob" || env.Data["reason"] != "Incident #42" || env.Data["connection_id"] != id.String() {
			t.Fatalf("event: %s", r.Envelope)
		}
	}
	if n != 1 {
		t.Fatalf("%d termination events", n)
	}
}

func paris(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}
