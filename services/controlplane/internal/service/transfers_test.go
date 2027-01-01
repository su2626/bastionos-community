// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"fmt"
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

// TestFileTransfers covers the gateway's report of file operations, their
// audit and their list (EP-SSH-03).
func TestFileTransfers(t *testing.T) {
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
		`{"name":"files","effect":"allow","protocols":["ssh"],"actions":["download"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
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
	if strings.Join(g.Actions, ",") != "download" {
		t.Fatalf("grant actions: %v", g.Actions)
	}
	id := g.ID
	report := func(items ...gatewayapi.TransferItem) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/transfers", gatewayapi.TransfersRequest{OrgID: acme.ID, Items: items})
	}
	started := time.Now().Add(-time.Minute).UTC()
	get := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: "download", Path: "/etc/hostname", Bytes: 6,
		Outcome: "ok", StartedAt: started, EndedAt: started.Add(time.Second)}
	put := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: "upload", Path: "notes.txt",
		Outcome: "denied", StartedAt: started.Add(2 * time.Second), EndedAt: started.Add(2 * time.Second)}
	mv := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: "rename", Path: "a", TargetPath: "b",
		Outcome: "denied", StartedAt: started.Add(3 * time.Second), EndedAt: started.Add(3 * time.Second)}

	// Nothing was relayed yet: nothing to report.
	expect(t, report(get), http.StatusConflict, "CONNECTION_STATE")
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// Malformed reports are refused as a whole.
	expect(t, report(), http.StatusBadRequest, "")
	for _, bad := range []func(i *gatewayapi.TransferItem){
		func(i *gatewayapi.TransferItem) { i.ID = uuid.Nil },
		func(i *gatewayapi.TransferItem) { i.Channel = 0 },
		func(i *gatewayapi.TransferItem) { i.Operation = "chmod" },
		func(i *gatewayapi.TransferItem) { i.Outcome = "maybe" },
		func(i *gatewayapi.TransferItem) { i.Path = "" },
		func(i *gatewayapi.TransferItem) { i.Path = "a\x00b" },
		func(i *gatewayapi.TransferItem) { i.TargetPath = "b" },
		func(i *gatewayapi.TransferItem) { i.Bytes = -1 },
		func(i *gatewayapi.TransferItem) { i.EndedAt = i.StartedAt.Add(-time.Second) },
	} {
		i := get
		bad(&i)
		expect(t, report(get, i), http.StatusBadRequest, "")
	}
	m := mv
	m.TargetPath = ""
	expect(t, report(m), http.StatusBadRequest, "")
	m = mv
	m.Bytes = 3
	expect(t, report(m), http.StatusBadRequest, "")
	// Only the gateway that holds the connection reports.
	peer = "spiffe://bastionos/gateway/ssh/gw-1"
	expect(t, report(get), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway

	expect(t, report(get, put), http.StatusNoContent, "")
	expect(t, report(get, mv), http.StatusNoContent, "") // a retried item is recorded once

	// The list: readers of the connection history of the organization.
	list := base + "/connections/" + id.String() + "/transfers"
	rec = eve.do(http.MethodGet, list+"?limit=2", "")
	expect(t, rec, http.StatusOK, "")
	type item struct {
		ID         uuid.UUID `json:"id"`
		Operation  string    `json:"operation"`
		Path       string    `json:"path"`
		TargetPath string    `json:"target_path"`
		Bytes      int64     `json:"bytes"`
		Outcome    string    `json:"outcome"`
	}
	page := decode[struct {
		Items      []item `json:"items"`
		NextCursor string `json:"next_cursor"`
	}](t, rec)
	if len(page.Items) != 2 || page.Items[0].ID != get.ID || page.Items[0].Bytes != 6 || page.Items[1].Outcome != "denied" ||
		page.NextCursor == "" {
		t.Fatalf("first page: %s", rec.Body)
	}
	rec = eve.do(http.MethodGet, list+"?limit=2&cursor="+page.NextCursor, "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"target_path":"b"`) || strings.Contains(rec.Body.String(), "next_cursor") {
		t.Fatalf("second page: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, list, ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, list, ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/connections/"+id.String()+"/transfers", ""),
		http.StatusNotFound, "")
	expect(t, eve.do(http.MethodGet, base+"/connections/"+uuid.NewString()+"/transfers", ""), http.StatusNotFound, "")

	// Each operation is audited once, as the user of the connection (newest
	// first).
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, r := range recs {
		var env struct {
			Schema  string              `json:"schema"`
			Outcome string              `json:"outcome"`
			Actor   struct{ ID string } `json:"actor"`
			Data    map[string]any      `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema != connect.FileTransfer {
			continue
		}
		if env.Actor.ID != bob.ID.String() || env.Data["connection_id"] != id.String() {
			t.Fatalf("event: %+v", env)
		}
		seen = append(seen, env.Data["operation"].(string)+":"+env.Outcome)
	}
	if strings.Join(seen, ",") != "rename:failure,upload:failure,download:success" {
		t.Fatalf("audited: %v", seen)
	}

	// ADR-0097: an operation is reported as started before it reaches the
	// target, then its end with the same ID. One row, completed once by
	// its end; both reports audited. A retried or later end, and an end
	// that names another path, change nothing.
	rm := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: "remove", Path: "old.log",
		Outcome: "started", StartedAt: started.Add(4 * time.Second), EndedAt: started.Add(4 * time.Second)}
	m = rm
	m.Bytes = 1
	expect(t, report(m), http.StatusBadRequest, "") // a started operation moved nothing yet
	expect(t, report(rm), http.StatusNoContent, "")
	row := func() item {
		t.Helper()
		rec := eve.do(http.MethodGet, list+"?limit=100", "")
		expect(t, rec, http.StatusOK, "")
		for _, it := range decode[struct {
			Items []item `json:"items"`
		}](t, rec).Items {
			if it.ID == rm.ID {
				return it
			}
		}
		t.Fatalf("%s not listed: %s", rm.ID, rec.Body)
		return item{}
	}
	if r := row(); r.Outcome != "started" || r.Path != "old.log" {
		t.Fatalf("started: %+v", r)
	}
	expect(t, report(rm), http.StatusNoContent, "") // a retried start
	other := rm
	other.Path, other.Outcome, other.EndedAt = "other.log", "ok", rm.StartedAt.Add(time.Second)
	expect(t, report(other), http.StatusNoContent, "")
	if r := row(); r.Outcome != "started" || r.Path != "old.log" {
		t.Fatalf("after an end for another path: %+v", r)
	}
	end := rm
	end.Outcome, end.EndedAt = "ok", rm.StartedAt.Add(time.Second)
	expect(t, report(end), http.StatusNoContent, "")
	expect(t, report(end), http.StatusNoContent, "") // retried
	late := end
	late.Outcome = "failed"
	expect(t, report(late), http.StatusNoContent, "")
	if r := row(); r.Outcome != "ok" || r.Path != "old.log" {
		t.Fatalf("ended: %+v", r)
	}
	recs, _, err = audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	seen = nil
	for _, r := range recs {
		var env struct {
			Outcome string         `json:"outcome"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Data["transfer_id"] == rm.ID.String() {
			seen = append(seen, env.Data["outcome"].(string)+":"+env.Outcome)
		}
	}
	if strings.Join(seen, ",") != "ok:success,started:success" {
		t.Fatalf("audited: %v", seen)
	}
	// The clipboard and exchange drive of native RDP clients (ADR-0135):
	// whole data with its SHA-256; a digest on another operation is refused.
	sum := strings.Repeat("ab", 32)
	paste := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: "paste", Path: "clipboard", Bytes: 12,
		SHA256: sum, Outcome: "ok", StartedAt: started.Add(4 * time.Second), EndedAt: started.Add(4 * time.Second)}
	cp := paste
	cp.ID, cp.Operation = uuid.Must(uuid.NewV7()), "copy"
	drive := paste
	drive.ID, drive.Operation, drive.Path = uuid.Must(uuid.NewV7()), "upload", "BastionOS/report.pdf"
	expect(t, report(paste, cp, drive), http.StatusNoContent, "")
	m = mv
	m.SHA256 = sum
	expect(t, report(m), http.StatusBadRequest, "")

	// A copy between two assets: each side names the other in its audit
	// event; of a connection this organization does not have, only the ID
	// both sides share is kept. It belongs to downloads and uploads alone.
	ref := gatewayapi.TransferCopy{ID: uuid.New(), Connection: id, Path: "/srv/app.yml"}
	near := get
	near.ID, near.Copy = uuid.Must(uuid.NewV7()), &ref
	far := near
	far.ID, far.Copy = uuid.Must(uuid.NewV7()), &gatewayapi.TransferCopy{ID: ref.ID, Connection: uuid.New(), Path: "/secret"}
	expect(t, report(near, far), http.StatusNoContent, "")
	for _, bad := range []gatewayapi.TransferCopy{{Connection: id, Path: "/a"}, {ID: ref.ID, Path: "/a"}, {ID: ref.ID, Connection: id}} {
		m = near
		m.ID, m.Copy = uuid.Must(uuid.NewV7()), &bad
		expect(t, report(m), http.StatusBadRequest, "")
	}
	m = mv
	m.Copy = &ref
	expect(t, report(m), http.StatusBadRequest, "")
	recs, _, err = audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	tied := map[any]string{}
	for _, r := range recs {
		var env struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if d := env.Data; d["copy_id"] != nil {
			tied[d["transfer_id"]] = fmt.Sprint(d["copy_id"], d["copy_connection_id"], d["copy_asset"], d["copy_path"])
		}
	}
	if len(tied) != 2 || tied[near.ID.String()] != fmt.Sprint(ref.ID.String(), id.String(), "web-01", "/srv/app.yml") ||
		tied[far.ID.String()] != fmt.Sprint(ref.ID.String(), nil, nil, nil) {
		t.Fatalf("audited: %v", tied)
	}
}
