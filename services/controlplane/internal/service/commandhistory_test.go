// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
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

// TestCommandHistory covers the organization's command history: its
// filters, order, pages and count, who may read it, and its CSV export
// with its audit (EP-AUD-02).
func TestCommandHistory(t *testing.T) {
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
	carol := a.user(acme.ID, "carol", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, eve, bobC, zed := a.login("alice"), a.login("eve"), a.login("bob"), a.login("zed")

	base := "/api/v1/orgs/" + acme.ID.String()
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	account := func(asset, address, username string) uuid.UUID {
		rec := alice.do(http.MethodPost, base+"/assets", `{"name":"`+asset+`","address":"`+address+`","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		rec = alice.do(http.MethodPost, base+"/assets/"+id.String()+"/accounts", `{"username":"`+username+`","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "target password"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	web01, db01 := account("web-01", "10.0.0.1", "root"), account("db-01", "10.0.0.2", "deploy")
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`","`+carol.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`","`+db01.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	open := func(user, acct, asset string) uuid.UUID {
		rec := gw.post("/login", gatewayapi.LoginRequest{Username: user, Password: "password of " + user, ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session,
			Account: acct, Asset: asset, Protocol: "ssh", EnforcesActions: true, ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		id := decode[gatewayapi.Grant](t, rec).ID
		expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
		return id
	}
	bobWeb, carolDB := open("bob", "root", "web-01"), open("carol", "deploy", "db-01")
	t0 := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	deny := &gatewayapi.CommandPolicyRef{ID: uuid.New(), Name: "no reboot", Version: 2, Action: "deny"}
	alert := &gatewayapi.CommandPolicyRef{ID: uuid.New(), Name: "watch sudo", Version: 1, Action: "alert"}
	line := func(conn uuid.UUID, at int, cmd string, p *gatewayapi.CommandPolicyRef) {
		expect(t, gw.post("/connections/"+conn.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{{
			ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "terminal", Command: cmd, StartedAt: t0.Add(time.Duration(at) * time.Minute), Policy: p}}}),
			http.StatusNoContent, "")
	}
	line(bobWeb, 0, "ls -la /etc", nil)
	line(bobWeb, 1, "sudo -i", alert)
	line(bobWeb, 2, "reboot", deny)
	line(carolDB, 3, "=cmd|' /C calc'!A0", nil)
	line(carolDB, 4, "Docker compose up -d", nil)

	type item struct {
		Command string `json:"command"`
		User    string `json:"username"`
		Asset   string `json:"asset_name"`
		Address string `json:"asset_address"`
		Account string `json:"account_username"`
		Proto   string `json:"protocol"`
		Conn    string `json:"connection_id"`
		Policy  *struct {
			Name   string `json:"name"`
			Action string `json:"action"`
		} `json:"policy"`
	}
	type page struct {
		Items      []item `json:"items"`
		NextCursor string `json:"next_cursor"`
		Total      int    `json:"total"`
		TotalExact bool   `json:"total_exact"`
	}
	list := base + "/commands"
	search := func(query string) page {
		t.Helper()
		rec := eve.do(http.MethodGet, list+"?"+query, "")
		expect(t, rec, http.StatusOK, "")
		return decode[page](t, rec)
	}
	commands := func(p page) string {
		var cs []string
		for _, i := range p.Items {
			cs = append(cs, i.Command)
		}
		return strings.Join(cs, " | ")
	}

	// Newest first, with the connection's user, asset and account.
	all := search("")
	if commands(all) != "Docker compose up -d | =cmd|' /C calc'!A0 | reboot | sudo -i | ls -la /etc" || all.Total != 5 || !all.TotalExact || all.NextCursor != "" {
		t.Fatalf("all: %+v", all)
	}
	if first := all.Items[0]; first.User != "carol" || first.Asset != "db-01" || first.Address != "10.0.0.2" || first.Account != "deploy" ||
		first.Proto != "ssh" || first.Conn != carolDB.String() {
		t.Fatalf("first: %+v", first)
	}
	if denied := all.Items[2]; denied.Policy == nil || denied.Policy.Name != "no reboot" || denied.Policy.Action != "deny" {
		t.Fatalf("denied: %+v", denied)
	}

	// Pages keep the order, both ways; the total is of the whole search.
	p1 := search("limit=2")
	p2 := search("limit=2&cursor=" + p1.NextCursor)
	p3 := search("limit=2&cursor=" + p2.NextCursor)
	if got := commands(p1) + " | " + commands(p2) + " | " + commands(p3); got != commands(all) || p1.Total != 5 || p3.NextCursor != "" {
		t.Fatalf("pages: %s", got)
	}
	up := search("order=asc&limit=3")
	if got := commands(up) + " | " + commands(search("order=asc&limit=3&cursor="+up.NextCursor)); got != "ls -la /etc | sudo -i | reboot | =cmd|' /C calc'!A0 | Docker compose up -d" {
		t.Fatalf("ascending: %s", got)
	}

	// Each filter narrows, and they combine.
	for query, want := range map[string]string{
		"q=DOCKER":                       "Docker compose up -d",
		"q=" + url.QueryEscape("-"):      "Docker compose up -d | sudo -i | ls -la /etc",
		"user=BOB":                       "reboot | sudo -i | ls -la /etc",
		"asset=db-":                      "Docker compose up -d | =cmd|' /C calc'!A0",
		"asset=10.0.0.1":                 "reboot | sudo -i | ls -la /etc",
		"account=depl":                   "Docker compose up -d | =cmd|' /C calc'!A0",
		"protocol=ssh&limit=1":           "Docker compose up -d",
		"protocol=mysql":                 "",
		"decision=denied":                "reboot",
		"decision=alert":                 "sudo -i",
		"decision=accepted":              "Docker compose up -d | =cmd|' /C calc'!A0 | sudo -i | ls -la /etc",
		"user=bob&decision=accepted&q=s": "sudo -i | ls -la /etc",
		"from=" + url.QueryEscape(t0.Add(time.Minute).Format(time.RFC3339)) + "&until=" + url.QueryEscape(t0.Add(3*time.Minute).Format(time.RFC3339)): "reboot | sudo -i",
		"q=" + url.QueryEscape("100%_"): "",
	} {
		if got := commands(search(query)); got != want {
			t.Errorf("%s: got %q, want %q", query, got, want)
		}
	}
	if n := search("user=bob").Total; n != 3 {
		t.Fatalf("filtered total: %d", n)
	}

	// Refused: malformed searches, people without the connection history,
	// other organizations.
	for _, query := range []string{"cursor=AAAA", "decision=maybe", "order=up", "protocol=SSH", "limit=0", "q=" + strings.Repeat("x", 201),
		"from=" + url.QueryEscape(t0.Add(time.Hour).Format(time.RFC3339)) + "&until=" + url.QueryEscape(t0.Format(time.RFC3339))} {
		if rec := eve.do(http.MethodGet, list+"?"+query, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", query, rec.Code)
		}
	}
	for _, path := range []string{list, list + "/export"} {
		expect(t, bobC.do(http.MethodGet, path, ""), http.StatusForbidden, "")
		expect(t, zed.do(http.MethodGet, path, ""), http.StatusNotFound, "")
	}
	rec := zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/commands", "")
	expect(t, rec, http.StatusOK, "")
	if p := decode[page](t, rec); len(p.Items) != 0 || p.Total != 0 {
		t.Fatalf("another organization: %s", rec.Body)
	}

	// The export: the same matches as CSV, formulas defused.
	expect(t, eve.do(http.MethodGet, list+"/export?decision=maybe", ""), http.StatusBadRequest, "")
	rec = eve.do(http.MethodGet, list+"/export?user=carol&order=asc", "")
	expect(t, rec, http.StatusOK, "")
	if h := rec.Header(); h.Get("Content-Type") != "text/csv" || !strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="bastionos-commands-`) ||
		h.Get("Bastionos-Export-Truncated") != "false" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("export headers: %v", h)
	}
	body, bom := strings.CutPrefix(rec.Body.String(), "\xef\xbb\xbf")
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || !bom || len(rows) != 3 {
		t.Fatalf("export: %v %q", err, rec.Body)
	}
	if rows[0][0] != "started_at" || rows[0][1] != "command" || len(rows[1]) != len(rows[0]) {
		t.Fatalf("export header: %v", rows[0])
	}
	if got := rows[1]; got[0] != t0.Add(3*time.Minute).Format(time.RFC3339) || got[1] != "'=cmd|' /C calc'!A0" || got[2] != "accepted" ||
		got[4] != "carol" || got[7] != "db-01" || got[9] != "deploy" || got[15] != carolDB.String() {
		t.Fatalf("export row: %v", got)
	}
	rec = eve.do(http.MethodGet, list+"/export?decision=denied", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), "reboot,denied,no reboot v2,bob,") {
		t.Fatalf("denied export: %s", rec.Body)
	}

	// An export cut by its reader is audited all the same.
	cut := errors.New("reader gone")
	if err := conns.ExportCommands(ctx, acme.ID, connect.CommandFilter{Asset: "web-01"}, bob, uuid.Nil,
		func(bool) error { return nil }, func(connect.CommandRecord) error { return cut }); !errors.Is(err, cut) {
		t.Fatalf("cut export: %v", err)
	}

	// Each export is audited as its reader, with its filters.
	recs, _, err := audit.Search(ctx, a.db, acme.ID, audit.Filter{Category: "command"}, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var exports []string
	for _, r := range recs {
		var env struct {
			Schema string `json:"schema"`
			Actor  struct {
				Display string `json:"display"`
			} `json:"actor"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema == connect.CommandsExported {
			b, _ := json.Marshal(env.Data)
			exports = append(exports, env.Actor.Display+" "+string(b))
		}
	}
	if strings.Join(exports, "\n") != `bob {"asset":"web-01","format":"csv","rows":3,"truncated":false}`+"\n"+
		`eve {"decision":"denied","format":"csv","rows":1,"truncated":false}`+"\n"+
		`eve {"format":"csv","rows":2,"truncated":false,"user":"carol"}` {
		t.Fatalf("audited exports: %v", exports)
	}
}

func TestCommandCursor(t *testing.T) {
	c := connect.CommandCursor{At: time.Date(2026, 11, 19, 13, 44, 53, 123456000, time.UTC), ID: uuid.Must(uuid.NewV7())}
	got, err := connect.DecodeCommandCursor(c.Encode())
	if err != nil || !got.At.Equal(c.At) || got.ID != c.ID {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{"", "AAAA", "!", c.Encode() + "AA"} {
		if _, err := connect.DecodeCommandCursor(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}
