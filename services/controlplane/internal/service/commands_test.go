// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestCommands covers the gateway's report of commands, their exit
// status, their audit and their list (EP-SSH-06).
func TestCommands(t *testing.T) {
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
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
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
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh", EnforcesActions: true,
		ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if strings.Join(g.Actions, ",") != "connect" {
		t.Fatalf("grant actions: %v", g.Actions)
	}
	id := g.ID
	report := func(items ...gatewayapi.CommandItem) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: items})
	}
	started := time.Now().Add(-time.Minute).UTC()
	run := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "exec", Command: "uptime", StartedAt: started}
	line := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 2, Source: "terminal", Command: "export DB_PASSWORD=***",
		Redacted: true, StartedAt: started.Add(time.Second)}
	ended, early := started.Add(2*time.Second), started.Add(-time.Second)
	status := func(n int) *int { return &n }

	// Nothing was relayed yet: nothing to report.
	expect(t, report(run), http.StatusConflict, "CONNECTION_STATE")
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// Malformed reports are refused as a whole.
	expect(t, report(), http.StatusBadRequest, "")
	for n, bad := range []func(i *gatewayapi.CommandItem){
		func(i *gatewayapi.CommandItem) { i.ID = uuid.Nil },
		func(i *gatewayapi.CommandItem) { i.Channel = 0 },
		func(i *gatewayapi.CommandItem) { i.Source = "keyboard" },
		func(i *gatewayapi.CommandItem) { i.Command = "" },
		func(i *gatewayapi.CommandItem) { i.Command = "a\x00b" },
		func(i *gatewayapi.CommandItem) { i.Command = strings.Repeat("x", connect.MaxCommandBytes+1) },
		func(i *gatewayapi.CommandItem) { i.StartedAt = time.Time{} },
		func(i *gatewayapi.CommandItem) { i.ExitStatus = status(0) },                                          // without its end
		func(i *gatewayapi.CommandItem) { i.EndedAt = &ended },                                                // without its status
		func(i *gatewayapi.CommandItem) { i.ExitStatus, i.EndedAt = status(256), &ended },                     // out of range
		func(i *gatewayapi.CommandItem) { i.ExitStatus, i.EndedAt = status(0), &early },                       // before it started
		func(i *gatewayapi.CommandItem) { i.Source, i.ExitStatus, i.EndedAt = "terminal", status(0), &ended }, // lines have none
	} {
		it := run
		bad(&it)
		if rec := report(run, it); rec.Code != http.StatusBadRequest {
			t.Fatalf("case %d: got %d", n, rec.Code)
		}
	}
	// Only the gateway that holds the connection reports.
	peer = "spiffe://bastionos/gateway/ssh/gw-1"
	expect(t, report(run), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway

	expect(t, report(run, line), http.StatusNoContent, "")
	expect(t, report(run, line), http.StatusNoContent, "") // a retried report is recorded once
	// The exit status comes later, once.
	done := run
	done.ExitStatus, done.EndedAt = status(3), &ended
	expect(t, report(done), http.StatusNoContent, "")
	again := done
	again.ExitStatus = status(0)
	expect(t, report(again), http.StatusNoContent, "")
	// Not on a terminal line, even with the right ID.
	forged := line
	forged.Source, forged.ExitStatus, forged.EndedAt = "exec", status(1), &ended
	expect(t, report(forged), http.StatusNoContent, "")

	// The list: readers of the connection history of the organization.
	list := base + "/connections/" + id.String() + "/commands"
	rec = eve.do(http.MethodGet, list+"?limit=1", "")
	expect(t, rec, http.StatusOK, "")
	type item struct {
		ID         uuid.UUID `json:"id"`
		Source     string    `json:"source"`
		Command    string    `json:"command"`
		Redacted   bool      `json:"redacted"`
		ExitStatus *int      `json:"exit_status"`
		EndedAt    *string   `json:"ended_at"`
	}
	page := decode[struct {
		Items      []item `json:"items"`
		NextCursor string `json:"next_cursor"`
	}](t, rec)
	if len(page.Items) != 1 || page.Items[0].ID != run.ID || page.Items[0].ExitStatus == nil || *page.Items[0].ExitStatus != 3 ||
		page.Items[0].EndedAt == nil || page.NextCursor == "" {
		t.Fatalf("first page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, list+"?cursor="+page.NextCursor, "")
	expect(t, rec, http.StatusOK, "")
	second := decode[struct {
		Items      []item `json:"items"`
		NextCursor string `json:"next_cursor"`
	}](t, rec)
	if len(second.Items) != 1 || second.Items[0].Command != "export DB_PASSWORD=***" || !second.Items[0].Redacted ||
		second.Items[0].ExitStatus != nil || second.NextCursor != "" {
		t.Fatalf("second page: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, list, ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, list, ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/connections/"+id.String()+"/commands", ""),
		http.StatusNotFound, "")
	expect(t, eve.do(http.MethodGet, base+"/connections/"+uuid.NewString()+"/commands", ""), http.StatusNotFound, "")

	// Each command is audited once, as the user of the connection (newest
	// first); its exit status is not an event of its own.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, r := range recs {
		var env struct {
			Schema string              `json:"schema"`
			Actor  struct{ ID string } `json:"actor"`
			Data   map[string]any      `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema != connect.SessionCommand {
			continue
		}
		if env.Actor.ID != bob.ID.String() || env.Data["connection_id"] != id.String() {
			t.Fatalf("event: %+v", env)
		}
		seen = append(seen, fmt.Sprint(env.Data["source"], ":", env.Data["command"], ":", env.Data["redacted"]))
	}
	if strings.Join(seen, ",") != "terminal:export DB_PASSWORD=***:true,exec:uptime:<nil>" {
		t.Fatalf("audited: %v", seen)
	}

	// A line entered while the web terminal was in a broadcast names it
	// (ADR-0148): listed with the commands, findable in the history and
	// audited; only a terminal line can name one.
	group := uuid.Must(uuid.NewV7())
	cast := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 2, Source: "terminal", Command: "systemctl restart nginx",
		StartedAt: started.Add(3 * time.Second), Broadcast: &group}
	badCast := run
	badCast.ID, badCast.Broadcast = uuid.Must(uuid.NewV7()), &group
	expect(t, report(badCast), http.StatusBadRequest, "")
	nilCast := cast
	nilCast.ID, nilCast.Broadcast = uuid.Must(uuid.NewV7()), &uuid.Nil
	expect(t, report(nilCast), http.StatusBadRequest, "")
	expect(t, report(cast), http.StatusNoContent, "")
	rec = eve.do(http.MethodGet, list+"?limit=500", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"broadcast":"`+group.String()+`"`) || strings.Count(rec.Body.String(), `"broadcast"`) != 1 {
		t.Fatalf("broadcast in the list: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, base+"/commands?broadcast="+group.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), "systemctl restart nginx") || strings.Contains(rec.Body.String(), "uptime") {
		t.Fatalf("history of the broadcast: %s", rec.Body)
	}
	expect(t, eve.do(http.MethodGet, base+"/commands?broadcast=nope", ""), http.StatusBadRequest, "")
	recs, _, err = audit.List(ctx, a.db, acme.ID, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range recs {
		if strings.Contains(string(r.Envelope), `"broadcast":"`+group.String()+`"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("the broadcast is not audited")
	}

	// Many sessions report at once: their reports share transactions,
	// each is still recorded or refused on its own, and the chain holds.
	ids := []uuid.UUID{id}
	for range 3 {
		rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
			EnforcesActions: true, ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		c := decode[gatewayapi.Grant](t, rec).ID
		expect(t, gw.post("/connections/"+c.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
		ids = append(ids, c)
	}
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		EnforcesActions: true, ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	idle := decode[gatewayapi.Grant](t, rec).ID // never started
	before, err := audit.Verify(ctx, a.db, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	const reports = 80
	errs := make([]error, reports)
	var wg sync.WaitGroup
	for n := range reports {
		wg.Go(func() {
			conn, gateway := ids[n%len(ids)], sshGateway
			switch n % 20 {
			case 7:
				gateway = "spiffe://bastionos/gateway/ssh/gw-1" // not the holder
			case 13:
				conn = idle
			}
			errs[n] = conns.AddCommands(ctx, acme.ID, conn, gateway, []connect.Command{{ID: uuid.Must(uuid.NewV7()), Channel: 1,
				Source: connect.SourceTerminal, Command: fmt.Sprintf("echo %d", n), StartedAt: time.Now()}})
		})
	}
	wg.Wait()
	refused := 0
	for n, err := range errs {
		switch {
		case n%20 == 7 || n%20 == 13:
			if !errors.Is(err, connect.ErrState) {
				t.Fatalf("report %d: %v, want the connection's state refused", n, err)
			}
			refused++
		case err != nil:
			t.Fatalf("report %d: %v", n, err)
		}
	}
	after, err := audit.Verify(ctx, a.db, acme.ID)
	if err != nil {
		t.Fatalf("chain after concurrent reports: %v", err)
	}
	if after-before != int64(reports-refused) {
		t.Fatalf("%d events for %d recorded reports", after-before, reports-refused)
	}
}
