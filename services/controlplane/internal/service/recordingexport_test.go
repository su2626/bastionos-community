// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// TestRecordingExportModuleAPI (ADR-0136): Compliance Center reads a
// recording only for a member who holds recordings:export and oversees
// the session's user, checked on every call, and each reading is audited
// as an export.
func TestRecordingExportModuleAPI(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	eve := a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	sam := a.user(acme.ID, "sam", "")
	role, _ := uuid.Parse(a.customRole(t, acme.ID, "Exporter", "sessions:read", "recordings:read", "recordings:export"))
	if _, err := a.authz.BindCustom(ctx, acme.ID, role, sam.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	aliceC := a.login("alice")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceC.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = aliceC.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, aliceC.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")

	objects := &memObjects{objects: map[string][]byte{}}
	keys := &memKeys{keys: map[string][]byte{}}
	conns := connect.New(a.db, inv)
	conns.Vault = v
	conns.Replayer = &connect.Replayer{Objects: objects, Keys: keys}
	gmux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(gmux)
	gw := &gatewayClient{t: t, mux: gmux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	id := decode[gatewayapi.Grant](t, rec).ID
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	obj, ct := sealRecording(t, keys, acme.ID, id, 1, "ran: uptime\r\n")
	objects.put(connect.RecordingObjectKey(acme.ID, id, 1), obj)
	started := time.Now().Add(-time.Minute).UTC()
	expect(t, gw.post("/connections/"+id.String()+"/recordings", gatewayapi.RecordingRequest{OrgID: acme.ID, Channel: 1, KeyCiphertext: ct,
		Size: int64(len(obj)), SHA256: sha(obj), StartedAt: started, EndedAt: started.Add(30 * time.Second)}), http.StatusNoContent, "")

	lic := entitledModules{"compliance-center": true}
	mmux := http.NewServeMux()
	(&moduleapi.Handler{DB: a.db, Access: a.srv.Access, License: lic, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Authz: a.authz, Roles: a.authz, Recordings: conns, Scopes: a.authz,
		Peer: func(r *http.Request) string { return r.Header.Get("X-Test-Peer") }}).Register(mmux)
	cc := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/compliance-center", org: acme.ID}
	other := &moduleClient{t: t, mux: mmux, peer: "spiffe://bastionos/module/security-intelligence", org: acme.ID}
	export := uuid.NewString()
	session := func(u uuid.UUID) string { return "/recordings/" + id.String() + "?user=" + u.String() }
	stream := func(u uuid.UUID) string {
		return "/recordings/" + id.String() + "/1?user=" + u.String() + "&export=" + export
	}

	expect(t, other.do(http.MethodGet, session(alice.ID), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, cc.do(http.MethodGet, "/recordings/"+id.String(), ""), http.StatusBadRequest, "")
	expect(t, cc.do(http.MethodGet, "/recordings/"+id.String()+"/1?user="+alice.ID.String(), ""), http.StatusBadRequest, "")
	// Without recordings:export: bob, and eve (an auditor replays, she
	// does not export).
	expect(t, cc.do(http.MethodGet, session(bob.ID), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, cc.do(http.MethodGet, stream(eve.ID), ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, cc.do(http.MethodGet, session(uuid.New()), ""), http.StatusForbidden, "FORBIDDEN")
	// Sam may export, but does not oversee bob: not found.
	expect(t, cc.do(http.MethodGet, session(sam.ID), ""), http.StatusNotFound, "")
	expect(t, cc.do(http.MethodGet, stream(sam.ID), ""), http.StatusNotFound, "")
	expect(t, cc.do(http.MethodGet, "/recordings/"+uuid.NewString()+"?user="+alice.ID.String(), ""), http.StatusNotFound, "")

	rec = cc.do(http.MethodGet, session(alice.ID), "")
	expect(t, rec, http.StatusOK, "")
	s := decode[moduleapi.RecordingSession](t, rec)
	if s.Username != "bob" || s.Account != "root" || s.Asset != "web-01" || s.Protocol != "ssh" || len(s.Recordings) != 1 ||
		s.Recordings[0].Status != "stored" || s.Recordings[0].Channel != 1 {
		t.Fatalf("session: %s", rec.Body)
	}
	rec = cc.do(http.MethodGet, stream(alice.ID), "")
	expect(t, rec, http.StatusOK, "")
	if rec.Header().Get("Content-Type") != "application/x-asciicast" || !strings.Contains(rec.Body.String(), `"ran: uptime\r\n"`) {
		t.Fatalf("stream: %v %q", rec.Header(), rec.Body)
	}
	expect(t, cc.do(http.MethodGet, "/recordings/"+id.String()+"/2?user="+alice.ID.String()+"&export="+export, ""), http.StatusNotFound, "")

	// The reading is audited as an export, by alice, naming the module.
	events, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range events {
		var env audit.Envelope
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema != connect.RecordingExported {
			continue
		}
		n++
		if env.Actor.ID != alice.ID.String() || env.Data["module"] != "compliance-center" ||
			env.Data["recording_export_id"] != export || env.Data["user_id"] != bob.ID.String() {
			t.Fatalf("export event: %+v", env)
		}
	}
	if n != 1 {
		t.Fatalf("%d export events", n)
	}

	delete(lic, "compliance-center")
	expect(t, cc.do(http.MethodGet, stream(alice.ID), ""), http.StatusForbidden, "MODULE_NOT_ENTITLED")
}

// TestRecordingExportOperations (ADR-0136): the console's export
// operations need recordings:export; an export is shown only to whoever
// oversees the session's user; the video is streamed from the module.
func TestRecordingExportOperations(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	sam := a.user(acme.ID, "sam", "")
	role, _ := uuid.Parse(a.customRole(t, acme.ID, "Exporter", "sessions:read", "recordings:read", "recordings:export"))
	if _, err := a.authz.BindCustom(ctx, acme.ID, role, sam.ID, uuid.Nil, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	aliceC, eveC, samC := a.login("alice"), a.login("eve"), a.login("sam")
	base := "/api/v1/orgs/" + acme.ID.String()
	module := "/module/v1/orgs/" + acme.ID.String()

	exportID := uuid.NewString()
	video := strings.Repeat("\x00\x00\x00\x18ftypisom", 4096)
	item := func(id string, user uuid.UUID) string {
		return `{"id":"` + id + `","session":{"user_id":"` + user.String() + `"}}`
	}
	var mu sync.Mutex
	var got []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == module+"/recording-exports":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[` + item(exportID, bob.ID) + `,` + item(uuid.NewString(), sam.ID) + `]}`))
		case r.Method == http.MethodGet && r.URL.Path == module+"/recording-exports/"+exportID:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(item(exportID, bob.ID)))
		case r.Method == http.MethodGet && r.URL.Path == module+"/recording-exports/"+exportID+"/content":
			w.Header().Set("Content-Type", "video/mp4")
			w.Header().Set("X-Content-SHA256", strings.Repeat("a", 64))
			_, _ = w.Write([]byte(video))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(item(exportID, bob.ID)))
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"type":"about:blank","title":"Not found","status":404,"code":"NOT_FOUND"}`))
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	a.srv.Modules = modules.New(map[string]*url.URL{modules.ComplianceCenter: u}, func(string) *http.Client { return srv.Client() })
	calls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}

	// The right is a dedicated one: an auditor does not export.
	expect(t, eveC.do(http.MethodGet, base+"/recording-exports", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, eveC.do(http.MethodGet, base+"/recording-exports/"+exportID+"/content", ""), http.StatusForbidden, "FORBIDDEN")
	if calls() != 0 {
		t.Fatal("a refused operation reached the module")
	}
	// Making one needs the module entitled: the test license does not.
	a.srv.License = testLicense(t, a, "pro-active", alice.ID)
	expect(t, aliceC.do(http.MethodPost, base+"/recording-exports", `{"connection_id":"`+uuid.NewString()+`","channel":1}`),
		http.StatusForbidden, "MODULE_NOT_ENTITLED")
	expect(t, aliceC.do(http.MethodPost, base+"/recording-exports", `{"channel":1}`), http.StatusBadRequest, "")

	// Alice oversees everyone: both exports; Sam only his own.
	rec := aliceC.do(http.MethodGet, base+"/recording-exports", "")
	expect(t, rec, http.StatusOK, "")
	if n := strings.Count(rec.Body.String(), `"id"`); n != 2 {
		t.Fatalf("alice's list: %s", rec.Body)
	}
	mu.Lock()
	if p := got[len(got)-1].Header.Get(modules.HeaderPermissions); !strings.Contains(p, "recordings:export") {
		t.Fatalf("permissions forwarded: %q", p)
	}
	mu.Unlock()
	rec = samC.do(http.MethodGet, base+"/recording-exports", "")
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), exportID) || strings.Count(rec.Body.String(), `"id"`) != 1 {
		t.Fatalf("sam's list: %s", rec.Body)
	}
	expect(t, samC.do(http.MethodGet, base+"/recording-exports/"+exportID, ""), http.StatusNotFound, "")
	expect(t, samC.do(http.MethodGet, base+"/recording-exports/"+exportID+"/content", ""), http.StatusNotFound, "")
	expect(t, samC.do(http.MethodDelete, base+"/recording-exports/"+exportID, ""), http.StatusNotFound, "")

	// The video, streamed, with the module's digest.
	rec = aliceC.do(http.MethodGet, base+"/recording-exports/"+exportID+"/content", "")
	expect(t, rec, http.StatusOK, "")
	if rec.Body.String() != video || rec.Header().Get("Content-Type") != "video/mp4" || rec.Header().Get("X-Content-SHA256") != strings.Repeat("a", 64) ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="recording-export-`+exportID+`.mp4"` {
		t.Fatalf("content: %d bytes, %v", rec.Body.Len(), rec.Header())
	}
	other := uuid.NewString()
	expect(t, aliceC.do(http.MethodGet, base+"/recording-exports/"+other+"/content", ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, aliceC.do(http.MethodDelete, base+"/recording-exports/"+exportID, ""), http.StatusNoContent, "")
}
