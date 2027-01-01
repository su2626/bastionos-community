// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestDeleteAssetWithItsHistory covers ADR-0164 through the API: who may
// delete an asset and who may erase its history, what stays in each case,
// a bucket that refuses, and a recording uploaded after the erasure.
func TestDeleteAssetWithItsHistory(t *testing.T) {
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
	a.user(acme.ID, "oscar", authz.RoleOrgOperator)
	a.user(acme.ID, "sam", authz.RoleOrgSupervisor)
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice, oscar, sam, eve, zed := a.login("alice"), a.login("oscar"), a.login("sam"), a.login("eve"), a.login("zed")
	base := "/api/v1/orgs/" + acme.ID.String()

	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	objects := &memObjects{objects: map[string][]byte{}}
	keys := &memKeys{keys: map[string][]byte{}}
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Objects = v, objects
	a.srv.Connections, a.srv.Vault = conns, v
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	asset := func(name string) uuid.UUID {
		t.Helper()
		rec := alice.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		rec = alice.do(http.MethodPost, base+"/assets/"+id.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "target password"}); err != nil {
			t.Fatal(err)
		}
		expect(t, alice.do(http.MethodPost, base+"/access-policies",
			`{"name":"to `+name+`","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+id.String()+`"]}}`),
			http.StatusCreated, "")
		return id
	}
	report := func(conn uuid.UUID, channel int) int {
		t.Helper()
		obj, ct := sealRecording(t, keys, acme.ID, conn, channel, "ran: uptime\r\n")
		objects.put(connect.RecordingObjectKey(acme.ID, conn, channel), obj)
		started := time.Now().Add(-time.Minute).UTC()
		return gw.post("/connections/"+conn.String()+"/recordings", gatewayapi.RecordingRequest{OrgID: acme.ID, Channel: channel,
			KeyCiphertext: ct, Size: int64(len(obj)), SHA256: sha(obj), StartedAt: started, EndedAt: started.Add(time.Second)}).Code
	}
	open := func(name string) uuid.UUID {
		t.Helper()
		rec := gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session,
			Account: "root", Asset: name, Protocol: "ssh", ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		id := decode[gatewayapi.Grant](t, rec).ID
		expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
		if code := report(id, 1); code != http.StatusNoContent {
			t.Fatalf("recording: %d", code)
		}
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO commands (id, org_id, connection_id, channel, source, command, started_at)
				VALUES ($1, $2, $3, 1, 'terminal', 'uptime', now())`, uuid.New(), acme.ID, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	end := func(id uuid.UUID) {
		t.Helper()
		expect(t, gw.post("/connections/"+id.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	}
	count := func(table string, conn uuid.UUID) (n int) {
		t.Helper()
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE org_id = $1 AND connection_id = $2", acme.ID, conn).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stored := func(conn uuid.UUID, channel int) bool {
		_, _, err := objects.Get(ctx, connect.RecordingObjectKey(acme.ID, conn, channel))
		return err == nil
	}
	path := func(id uuid.UUID) string { return base + "/assets/" + id.String() }
	request := func(by *session, id uuid.UUID, history string) string {
		t.Helper()
		rec := by.do(http.MethodPost, path(id)+"/deletion-requests", `{"reason":"replaced","history":"`+history+`"}`)
		expect(t, rec, http.StatusCreated, "")
		return base + "/asset-deletion-requests/" + decodeID(t, rec.Body.String()).String()
	}
	audited := func(schema string) (out []string) {
		t.Helper()
		recs, _, err := auditList(ctx, a, acme.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if strings.Contains(r, `"`+schema+`"`) {
				out = append(out, r)
			}
		}
		return out
	}

	// Kept: the asset goes, its session stays, under its name.
	kept := asset("kept-01")
	keptConn := open("kept-01")
	expect(t, oscar.do(http.MethodPatch, path(kept), `{"status":"disabled"}`), http.StatusOK, "")
	ask := request(oscar, kept, "keep")
	expect(t, sam.do(http.MethodPost, ask+"/approve", ""), http.StatusConflict, "ASSET_HAS_OPEN_SESSIONS")
	end(keptConn)
	expect(t, eve.do(http.MethodPost, ask+"/approve", ""), http.StatusForbidden, "")
	expect(t, eve.do(http.MethodGet, path(kept)+"/deletion", ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodPost, ask+"/approve", ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodPost, strings.Replace(ask, acme.ID.String(), beta.ID.String(), 1)+"/approve", ""), http.StatusNotFound, "")
	rec := sam.do(http.MethodGet, path(kept)+"/deletion", "")
	expect(t, rec, http.StatusOK, "")
	var d apigen.AssetDeletion
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Sessions != 1 || d.OpenSessions != 0 || d.Recordings != 1 || d.RecordingBytes == 0 || d.Commands != 1 || d.RulesDeleted != 1 || d.MayEraseHistory {
		t.Errorf("preview: %+v", d)
	}
	expect(t, sam.do(http.MethodPost, ask+"/approve", ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodGet, path(kept), ""), http.StatusNotFound, "")
	rec = eve.do(http.MethodGet, base+"/connections/"+keptConn.String(), "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"kept-01"`) {
		t.Errorf("history without the name: %s", rec.Body)
	}

	// Erased: everything the session held goes, and nothing else.
	gone := asset("gone-01")
	first, second := open("gone-01"), open("gone-01")
	// A recording the retention purged: a bucket with versions still has it.
	if code := report(first, 3); code != http.StatusNoContent {
		t.Fatalf("recording: %d", code)
	}
	if err := a.db.InOrgAsOwner(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE recordings SET status = 'purged', purged_at = now() WHERE org_id = $1 AND connection_id = $2 AND channel = 3", acme.ID, first)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	end(first)
	end(second)
	expect(t, oscar.do(http.MethodPatch, path(gone), `{"status":"disabled"}`), http.StatusOK, "")
	ask = request(oscar, gone, "erase")
	// Neither the operator nor the supervisor erases a history.
	expect(t, sam.do(http.MethodPost, ask+"/approve", ""), http.StatusForbidden, "HISTORY_ERASE_REQUIRED")
	expect(t, alice.do(http.MethodPost, ask+"/approve", ""), http.StatusOK, "")

	// The bucket refuses (Object Lock): nothing of the session goes, and
	// the erasure waits.
	objects.refuse = true
	if n, err := conns.EraseHistory(ctx); err == nil || n != 0 {
		t.Errorf("refused by the bucket: %d %v", n, err)
	}
	if count("recordings", first) != 2 || count("commands", first) != 1 {
		t.Error("a session lost its rows while its recording stayed")
	}
	objects.refuse = false
	if n, err := conns.EraseHistory(ctx); err != nil || n != 0 {
		t.Errorf("tried again too soon: %d %v", n, err)
	}
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE deleted_assets SET retry_at = now() - interval '1 second' WHERE org_id = $1", acme.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := conns.EraseHistory(ctx); err != nil || n != 2 {
		t.Fatalf("erased %d %v", n, err)
	}
	for _, id := range []uuid.UUID{first, second} {
		if count("recordings", id)+count("commands", id) != 0 || stored(id, 1) || stored(id, 3) {
			t.Errorf("session %s left something", id)
		}
		expect(t, alice.do(http.MethodGet, base+"/connections/"+id.String(), ""), http.StatusNotFound, "")
	}
	if count("recordings", keptConn) != 1 || count("commands", keptConn) != 1 || !stored(keptConn, 1) {
		t.Error("the kept history was touched")
	}
	// Once only, in the name of who asked, with what went.
	if n, err := conns.EraseHistory(ctx); err != nil || n != 0 {
		t.Errorf("second pass: %d %v", n, err)
	}
	if e := audited(connect.HistoryErased); len(e) != 1 || !strings.Contains(e[0], `"gone-01"`) || !strings.Contains(e[0], `"alice"`) ||
		!strings.Contains(e[0], `"connections":2`) || !strings.Contains(e[0], `"recordings":3`) {
		t.Errorf("audit of the erasure: %v", e)
	}

	// A gateway that uploads a recording of an erased session afterwards is
	// told all is well, and the object goes. Any other unknown session is
	// refused as before and keeps its object.
	if code := report(first, 2); code != http.StatusNoContent || stored(first, 2) {
		t.Errorf("late recording: %d, stored %v", code, stored(first, 2))
	}
	unknown := uuid.New()
	if code := report(unknown, 1); code != http.StatusConflict || !stored(unknown, 1) {
		t.Errorf("recording of an unknown session: %d, stored %v", code, stored(unknown, 1))
	}
}

// removeAsset disables an asset as by, an administrator, has another one
// ask for its deletion, and approves it.
func (a *testAPI) removeAsset(by *session, org, id uuid.UUID) {
	a.t.Helper()
	base := "/api/v1/orgs/" + org.String()
	expect(a.t, by.do(http.MethodPatch, base+"/assets/"+id.String(), `{"status":"disabled"}`), http.StatusOK, "")
	a.user(org, "remover", authz.RoleOrgAdmin)
	rec := a.login("remover").do(http.MethodPost, base+"/assets/"+id.String()+"/deletion-requests", `{"reason":"replaced"}`)
	expect(a.t, rec, http.StatusCreated, "")
	expect(a.t, by.do(http.MethodPost, base+"/asset-deletion-requests/"+decodeID(a.t, rec.Body.String()).String()+"/approve", ""), http.StatusOK, "")
}

func auditList(ctx context.Context, a *testAPI, org uuid.UUID) ([]string, int64, error) {
	recs, next, err := a.srv.Audit.List(ctx, org, 0, 1000)
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, string(r.Envelope))
	}
	return out, next, err
}
