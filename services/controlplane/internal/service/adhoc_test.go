// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

type adhocTargetJSON struct {
	AccountID    uuid.UUID  `json:"account_id"`
	AssetName    string     `json:"asset_name"`
	Refused      string     `json:"refused"`
	PolicyName   string     `json:"policy_name"`
	ConnectionID *uuid.UUID `json:"connection_id"`
	Status       string     `json:"status"`
}

type adhocRunJSON struct {
	ID       uuid.UUID         `json:"id"`
	Command  string            `json:"command"`
	Redacted bool              `json:"redacted"`
	Total    int               `json:"targets_total"`
	Refused  int               `json:"targets_refused"`
	Opened   int               `json:"targets_opened"`
	Targets  []adhocTargetJSON `json:"targets"`
}

// TestAdhocRuns covers ad hoc commands (ADR-0035): each target decided when
// the run is created, tickets of mode exec for the session that created
// it, the run's command in the grant, and who may read the runs.
func TestAdhocRuns(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "carol", "")
	alice, bobS, carol := a.login("alice"), a.login("bob"), a.login("carol")

	base := "/api/v1/orgs/" + acme.ID.String()
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	asset := func(name string) (uuid.UUID, uuid.UUID) {
		rec := alice.do(http.MethodPost, base+"/assets", `{"name":"`+name+`","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
		expect(t, rec, http.StatusCreated, "")
		id := decodeID(t, rec.Body.String())
		rec = alice.do(http.MethodPost, base+"/assets/"+id.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
		expect(t, rec, http.StatusCreated, "")
		account := decodeID(t, rec.Body.String())
		if _, err := inv.SetSecret(ctx, v, acme.ID, account, inventory.Secret{Password: "target password"}); err != nil {
			t.Fatal(err)
		}
		return id, account
	}
	web01, webRoot := asset("web-01")
	db01, dbRoot := asset("db-01")
	_, labRoot := asset("lab-01")
	for _, target := range []uuid.UUID{web01, db01} {
		expect(t, alice.do(http.MethodPost, base+"/access-policies",
			`{"name":"shell `+target.String()+`","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+target.String()+`"]}}`),
			http.StatusCreated, "")
	}
	expect(t, alice.do(http.MethodPost, base+"/command-policies",
		`{"name":"No reboot on databases","priority":1,"action":"deny","match":"exact","patterns":["reboot"],"targets":{"accounts":["`+dbRoot.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	runs := base + "/adhoc-runs"
	ids := func(accounts ...uuid.UUID) string {
		s := make([]string, len(accounts))
		for i, id := range accounts {
			s[i] = `"` + id.String() + `"`
		}
		return "[" + strings.Join(s, ",") + "]"
	}
	create := func(s *session, command string, accounts ...uuid.UUID) adhocRunJSON {
		t.Helper()
		rec := s.do(http.MethodPost, runs, `{"command":"`+command+`","account_ids":`+ids(accounts...)+`}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[adhocRunJSON](t, rec)
	}

	// Invalid runs.
	expect(t, bobS.do(http.MethodPost, runs, `{"command":" ","account_ids":`+ids(webRoot)+`}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, runs, `{"command":"uptime","account_ids":[]}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, runs, `{"command":"uptime","account_ids":`+ids(webRoot, webRoot)+`}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, runs, `{"command":"uptime","account_ids":`+ids(uuid.New())+`}`), http.StatusNotFound, "")

	// Each target is decided when the run is created.
	up := create(bobS, "uptime", webRoot, dbRoot, labRoot)
	if up.Total != 3 || up.Refused != 1 || up.Opened != 0 || len(up.Targets) != 3 ||
		up.Targets[0].Refused != "" || up.Targets[1].Refused != "" || up.Targets[2].Refused != connect.AdhocAccessDenied {
		t.Fatalf("uptime run: %+v", up)
	}
	reboot := create(bobS, "reboot", webRoot, dbRoot)
	if reboot.Refused != 1 || reboot.Targets[0].Refused != "" || reboot.Targets[1].Refused != connect.AdhocCommandPolicy ||
		reboot.Targets[1].PolicyName != "No reboot on databases" {
		t.Fatalf("reboot run: %+v", reboot)
	}
	secret := create(bobS, "deploy --token=s3cr3t", webRoot)
	if !secret.Redacted || strings.Contains(secret.Command, "s3cr3t") {
		t.Fatalf("secret run: %+v", secret)
	}

	// Tickets of mode exec, only for the targets that may still be opened,
	// only for the session that created the run.
	tickets := func(s *session, run uuid.UUID, accounts ...uuid.UUID) []string {
		t.Helper()
		rec := s.do(http.MethodPost, runs+"/"+run.String()+"/tickets", `{"account_ids":`+ids(accounts...)+`}`)
		expect(t, rec, http.StatusCreated, "")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
		}
		var out []string
		for _, it := range decode[struct {
			Items []struct {
				AccountID uuid.UUID `json:"account_id"`
				Ticket    string    `json:"ticket"`
			} `json:"items"`
		}](t, rec).Items {
			out = append(out, it.Ticket)
		}
		return out
	}
	tk := tickets(bobS, up.ID, webRoot, dbRoot, labRoot)
	if len(tk) != 2 {
		t.Fatalf("tickets: %d", len(tk))
	}
	expect(t, a.login("bob").do(http.MethodPost, runs+"/"+up.ID.String()+"/tickets", `{"account_ids":`+ids(webRoot)+`}`), http.StatusNotFound, "")
	expect(t, carol.do(http.MethodPost, runs+"/"+up.ID.String()+"/tickets", `{"account_ids":`+ids(webRoot)+`}`), http.StatusNotFound, "")
	if rt := tickets(bobS, reboot.ID, dbRoot); len(rt) != 0 {
		t.Fatalf("a target refused by a command policy got a ticket")
	}

	// A gateway that cannot run commands is refused; one that can gets the
	// run's command, never one of the browser's.
	old := tickets(bobS, reboot.ID, webRoot)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: old[0], EnforcesActions: true, Modes: true}), http.StatusConflict, "GATEWAY_OUTDATED")
	// Two tickets asked for the same target: the first redeemed runs, the
	// second runs nothing.
	twice := tickets(bobS, up.ID, webRoot)
	rec := gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: tk[0], EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	if g.Mode != connect.ModeExec || g.Command != "uptime" || g.AccountID != webRoot {
		t.Fatalf("grant: %+v", g)
	}
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: twice[0], EnforcesActions: true, Modes: true, Exec: true}), http.StatusUnauthorized, "UNAUTHENTICATED")
	if rest := tickets(bobS, up.ID, webRoot); len(rest) != 0 {
		t.Fatalf("a target already opened got a ticket again: %d", len(rest))
	}

	// The access changed between the run and its ticket: the target is
	// refused when the ticket is redeemed.
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"no db","effect":"deny","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+db01.String()+`"]}}`),
		http.StatusCreated, "")
	last := tickets(bobS, up.ID, dbRoot)
	expect(t, gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: last[0], EnforcesActions: true, Modes: true, Exec: true}), http.StatusForbidden, "ACCESS_DENIED")

	// The run shows what became of each target.
	rec = bobS.do(http.MethodGet, runs+"/"+up.ID.String(), "")
	expect(t, rec, http.StatusOK, "")
	got := decode[adhocRunJSON](t, rec)
	if got.Opened != 1 || got.Refused != 2 || got.Targets[0].ConnectionID == nil || *got.Targets[0].ConnectionID != g.ID ||
		got.Targets[0].Status == "" || got.Targets[1].Refused != connect.AdhocAccessDenied {
		t.Fatalf("run: %+v", got)
	}

	// Users read their own runs; sessions:read reads them all.
	count := func(s *session) int {
		t.Helper()
		rec := s.do(http.MethodGet, runs+"?limit=2", "")
		expect(t, rec, http.StatusOK, "")
		page := decode[struct {
			Items      []adhocRunJSON `json:"items"`
			NextCursor *string        `json:"next_cursor"`
		}](t, rec)
		n := len(page.Items)
		if page.NextCursor != nil {
			rec := s.do(http.MethodGet, runs+"?limit=2&cursor="+*page.NextCursor, "")
			expect(t, rec, http.StatusOK, "")
			n += len(decode[struct {
				Items []adhocRunJSON `json:"items"`
			}](t, rec).Items)
		}
		return n
	}
	if n := count(bobS); n != 3 {
		t.Fatalf("bob's runs: %d", n)
	}
	if n := count(carol); n != 0 {
		t.Fatalf("carol's runs: %d", n)
	}
	if n := count(alice); n != 3 {
		t.Fatalf("alice's runs: %d", n)
	}
	expect(t, carol.do(http.MethodGet, runs+"/"+up.ID.String(), ""), http.StatusNotFound, "")
	expect(t, alice.do(http.MethodGet, runs+"/"+up.ID.String(), ""), http.StatusOK, "")

	// Each run is audited, with its command redacted.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	for _, r := range recs {
		if strings.Contains(string(r.Envelope), connect.AdhocRunCreated) {
			audited++
		}
		if strings.Contains(string(r.Envelope), "s3cr3t") {
			t.Fatalf("secret audited: %s", r.Envelope)
		}
	}
	if audited != 3 {
		t.Fatalf("audited runs: %d", audited)
	}

	// Deleting an account removes it from the runs.
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM accounts WHERE org_id = $1 AND id = $2", acme.ID, labRoot)
		return err
	}); err != nil {
		t.Fatalf("delete an account of a run: %v", err)
	}
}
