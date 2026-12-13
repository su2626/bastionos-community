// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// sealTimed writes a recording whose outputs come at the given offsets.
func sealTimed(t *testing.T, keys *memKeys, org, conn uuid.UUID, channel int, started time.Time, header recording.Header,
	outputs map[time.Duration]string, order []time.Duration) ([]byte, string) {
	t.Helper()
	key, ct := keys.make(org.String())
	clock := started
	var buf bytes.Buffer
	w, err := recording.NewWriter(&buf, key, recording.Meta{Org: org.String(), Connection: conn.String(), Channel: channel,
		KeyCiphertext: ct, KeyContext: openbao.RecordingContext(org.String()), Started: started},
		header, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range order {
		clock = started.Add(d)
		if err := w.Output([]byte(outputs[d])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), ct
}

type searchPage struct {
	Items []struct {
		ConnectionID uuid.UUID `json:"connection_id"`
		Username     string    `json:"username"`
		AssetName    string    `json:"asset_name"`
		Hits         int       `json:"hits"`
		Items        []struct {
			Kind     string `json:"kind"`
			Channel  int    `json:"channel"`
			OffsetMS *int64 `json:"offset_ms"`
			Text     string `json:"text"`
		} `json:"items"`
	} `json:"items"`
	Total   int `json:"total"`
	Pending int `json:"pending"`
}

// TestRecordingSearch covers the indexing of recordings, the search, its
// permissions and audit, and the deletion of the text (ADR-0122).
func TestRecordingSearch(t *testing.T) {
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
	eveU := a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, eve, bobC, zed := a.login("alice"), a.login("eve"), a.login("bob"), a.login("zed")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"db-01","address":"10.0.0.2","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")

	objects := &memObjects{objects: map[string][]byte{}}
	keys := &memKeys{keys: map[string][]byte{}}
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "db-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	id := decode[gatewayapi.Grant](t, rec).ID
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	started := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Millisecond)
	// A shell: "rm -rx" corrected at the prompt, then psql showing a table.
	order := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second, 9 * time.Second}
	obj1, ct1 := sealTimed(t, keys, acme.ID, id, 1, started, recording.Header{Width: 80, Height: 24}, map[time.Duration]string{
		time.Second:     "\x1b[01;32mroot@db-01\x1b[00m:~# ",
		2 * time.Second: "rm -rx",
		3 * time.Second: "\b\x1b[Kf /var/tmp/cache\r\n",
		5 * time.Second: "root@db-01:~# export PGPASSWORD=hunter2\r\n",
		9 * time.Second: " id | total\r\n Invoices_2026 | 42\r\n",
	}, order)
	// A remote desktop: nothing to index.
	obj2, ct2 := sealTimed(t, keys, acme.ID, id, 2, started, recording.Header{Width: 1024, Height: 768, Kind: recording.KindGuacamole},
		map[time.Duration]string{time.Second: "4.sync,1.0;"}, []time.Duration{time.Second})
	for ch, o := range map[int]struct {
		obj []byte
		ct  string
	}{1: {obj1, ct1}, 2: {obj2, ct2}} {
		objects.put(connect.RecordingObjectKey(acme.ID, id, ch), o.obj)
		expect(t, gw.post("/connections/"+id.String()+"/recordings", gatewayapi.RecordingRequest{OrgID: acme.ID, Channel: ch,
			KeyCiphertext: o.ct, Size: int64(len(o.obj)), SHA256: sha(o.obj), StartedAt: started, EndedAt: started.Add(time.Minute)}),
			http.StatusNoContent, "")
	}
	// A command record of the channel, entered 2.5 s into it.
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO commands (id, org_id, connection_id, channel, source, command, started_at)
			VALUES ($1, $2, $3, 1, 'terminal', 'rm -rf /var/tmp/cache', $4)`, uuid.Must(uuid.NewV7()), acme.ID, id,
			started.Add(2500*time.Millisecond))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	search := func(c *session, q string, extra ...string) *searchPage {
		t.Helper()
		u := base + "/recording-search?q=" + url.QueryEscape(q)
		for _, e := range extra {
			u += "&" + e
		}
		rec := c.do(http.MethodGet, u, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("search %q: %d %s", q, rec.Code, rec.Body)
		}
		p := decode[searchPage](t, rec)
		return &p
	}

	// Without object storage and OpenBao, search is off.
	expect(t, eve.do(http.MethodGet, base+"/recording-search?q=invoices", ""), http.StatusConflict, "RECORDING_SEARCH_OFF")
	conns.Replayer = &connect.Replayer{Objects: objects, Keys: keys}
	expect(t, eve.do(http.MethodGet, base+"/recording-search?q=invoices", ""), http.StatusConflict, "RECORDING_SEARCH_OFF")
	conns.RecordingSearch = true

	// Not indexed yet: the command is found, two recordings are pending.
	p := search(eve, "rm -rf")
	if p.Pending != 2 || len(p.Items) != 1 || p.Items[0].Hits != 1 || p.Items[0].Items[0].Kind != "command" {
		t.Fatalf("before indexing: %+v", p)
	}
	if n, err := conns.IndexText(ctx); err != nil || n != 2 {
		t.Fatalf("indexed %d: %v", n, err)
	}
	if n, err := conns.IndexText(ctx); err != nil || n != 0 {
		t.Fatalf("indexed again %d: %v", n, err)
	}

	p = search(eve, "RM -RF")
	if p.Pending != 0 || p.Total != 1 || len(p.Items) != 1 {
		t.Fatalf("search: %+v", p)
	}
	s := p.Items[0]
	if s.ConnectionID != id || s.Username != "bob" || s.AssetName != "db-01" || s.Hits != 2 || len(s.Items) != 2 {
		t.Fatalf("session: %+v", s)
	}
	// In time order: the command (2.5 s), then the line shown at 3 s.
	cmd, out := s.Items[0], s.Items[1]
	if cmd.Kind != "command" || cmd.OffsetMS == nil || *cmd.OffsetMS != 2500 || cmd.Channel != 1 {
		t.Fatalf("command hit: %+v", cmd)
	}
	if out.Kind != "output" || out.OffsetMS == nil || *out.OffsetMS != 3000 || out.Text != "root@db-01:~# rm -rf /var/tmp/cache" {
		t.Fatalf("output hit: %+v %v", out, out.OffsetMS)
	}
	// A table name in the output, any case; secrets are redacted.
	if p := search(eve, "invoices_2026"); len(p.Items) != 1 || p.Items[0].Items[0].Text != " Invoices_2026 | 42" ||
		*p.Items[0].Items[0].OffsetMS != 9000 {
		t.Fatalf("table: %+v", p)
	}
	if p := search(eve, "hunter2"); len(p.Items) != 0 {
		t.Fatalf("secret found: %+v", p)
	}
	if p := search(eve, "PGPASSWORD=***"); len(p.Items) != 1 {
		t.Fatalf("redacted line: %+v", p)
	}
	// LIKE characters are text.
	if p := search(eve, "%_%"); len(p.Items) != 0 {
		t.Fatalf("wildcards: %+v", p)
	}
	// Filters.
	if p := search(eve, "rm -rf", "user=nobody"); len(p.Items) != 0 {
		t.Fatalf("user filter: %+v", p)
	}
	if p := search(eve, "rm -rf", "asset=DB-0", "protocol=ssh"); len(p.Items) != 1 {
		t.Fatalf("asset filter: %+v", p)
	}
	if p := search(eve, "rm -rf", "from="+url.QueryEscape(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))); len(p.Items) != 0 {
		t.Fatalf("from filter: %+v", p)
	}

	// Permissions and organizations.
	expect(t, bobC.do(http.MethodGet, base+"/recording-search?q=invoices", ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, base+"/recording-search?q=invoices", ""), http.StatusNotFound, "")
	rec = zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/recording-search?q=invoices", "")
	expect(t, rec, http.StatusOK, "")
	if p := decode[searchPage](t, rec); len(p.Items) != 0 {
		t.Fatalf("other organization: %+v", p)
	}
	expect(t, eve.do(http.MethodGet, base+"/recording-search?q=rm", ""), http.StatusBadRequest, "")
	expect(t, eve.do(http.MethodGet, base+"/recording-search?q=rm+-rf&cursor=x", ""), http.StatusBadRequest, "")

	// Each search is audited, by who searched, with the query.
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
		if env.Schema == connect.RecordingSearched {
			n++
			if env.Actor.ID != eveU.ID.String() || env.Data["q"] == nil {
				t.Fatalf("event: %s", r.Envelope)
			}
		}
	}
	if n != 9 {
		t.Fatalf("%d search events", n)
	}

	// forget-text deletes the text; with search on, it is indexed again.
	if lines, err := connect.ForgetText(ctx, a.db, acme.ID); err != nil || lines != 4 {
		t.Fatalf("forget: %d %v", lines, err)
	}
	if p := search(eve, "invoices"); len(p.Items) != 0 || p.Pending != 2 {
		t.Fatalf("after forget: %+v", p)
	}
	if n, err := conns.IndexText(ctx); err != nil || n != 2 {
		t.Fatalf("indexed %d: %v", n, err)
	}
	// Retention deletes the text with the object.
	if _, err := purgeRecordings(ctx, a.db, objects, "acme", time.Now().Add(time.Hour), true); err != nil {
		t.Fatal(err)
	}
	if p := search(eve, "invoices"); len(p.Items) != 0 {
		t.Fatalf("after purge: %+v", p)
	}
	// The command record stays, without a replay.
	if p := search(eve, "rm -rf"); len(p.Items) != 1 || p.Items[0].Hits != 1 || p.Items[0].Items[0].OffsetMS != nil {
		t.Fatalf("after purge: %+v", p)
	}
}
