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
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/libs/go/platform/losslimit"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// totpClock moves the second-factor clock 30 seconds per code, so a test
// may use as many codes as it needs (each step is accepted once).
type totpClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *totpClock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *totpClock) code(t *testing.T, secret string) string {
	t.Helper()
	c.mu.Lock()
	c.now = c.now.Add(mfa.Period * time.Second)
	at := c.now
	c.mu.Unlock()
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: mfa.Period, Digits: mfa.Digits, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// enrol sets up an authenticator app for the user of s and returns its
// secret; s becomes the confirmed session.
func (c *totpClock) enrol(t *testing.T, s *session) string {
	t.Helper()
	rec := s.do(http.MethodPost, "/api/v1/me/mfa/totp", "")
	expect(t, rec, http.StatusCreated, "")
	secret := decode[struct {
		Secret string `json:"secret"`
	}](t, rec).Secret
	rec = s.do(http.MethodPost, "/api/v1/me/mfa/totp/confirm", `{"code":"`+c.code(t, secret)+`"}`)
	expect(t, rec, http.StatusOK, "")
	s.rotate(t, rec, decode[struct {
		Session sessionBody `json:"session"`
	}](t, rec).Session.CSRF)
	return secret
}

type freezeBody struct {
	ID                    uuid.UUID `json:"id"`
	Scope                 string    `json:"scope"`
	Username              string    `json:"username"`
	AssetName             string    `json:"asset_name"`
	CreatedByUsername     string    `json:"created_by_username"`
	LiftedAt              *string   `json:"lifted_at"`
	LiftMethod            string    `json:"lift_method"`
	ConnectionsTerminated *int      `json:"connections_terminated"`
	SessionsRevoked       *int      `json:"sessions_revoked"`
}

type progressBody struct {
	Presented []struct {
		Username string `json:"username"`
	} `json:"presented"`
	Threshold int  `json:"threshold"`
	Done      bool `json:"done"`
}

type quorumBody struct {
	Configured bool `json:"configured"`
	Generation int  `json:"generation"`
	Threshold  int  `json:"threshold"`
	Armed      bool `json:"armed"`
	Holders    []struct {
		Username string `json:"username"`
		HasKey   bool   `json:"has_key"`
	} `json:"holders"`
	Proposal *struct {
		Threshold int `json:"threshold"`
	} `json:"proposal"`
	Lift *progressBody `json:"lift"`
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestPanicMode covers ADR-0046 end to end: targeted freezes of a member
// and of an asset, the full freeze with the console read-only, the lift
// by a quorum of key holders, and a change of the quorum approved by it.
func TestPanicMode(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	clock := &totpClock{now: time.Now().UTC()}
	a.srv.MFA = mfa.New(a.db, &fakeTransit{})
	a.srv.MFA.SetNow(clock.get)
	a.srv.Panic = panicmode.New(a.db)

	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "rita", authz.RoleOrgResponder)
	carlU := a.user(store.SystemOrgID, "carl", "")
	danaU := a.user(store.SystemOrgID, "dana", "")
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	alice, eve, bobC, rita := a.login("alice"), a.login("eve"), a.login("bob"), a.login("rita")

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
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		LossLimit: a.srv.Panic.GatewayLossLimit, Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	gwLogin := func() string {
		t.Helper()
		rec := gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.SessionResponse](t, rec).Session
	}
	connectAs := func(token string) *httptest.ResponseRecorder {
		return gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
			ClientAddress: "192.0.2.10"})
	}
	heartbeat := func(id uuid.UUID) bool {
		t.Helper()
		rec := gw.post("/connections/"+id.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.HeartbeatResponse](t, rec).Terminate
	}
	open := func() uuid.UUID {
		t.Helper()
		rec := connectAs(gwLogin())
		expect(t, rec, http.StatusOK, "")
		id := decode[gatewayapi.Grant](t, rec).ID
		expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
		return id
	}
	// Only a freeze of the asset says why (the asset is suspect, not the
	// user); other freezes give the plain refusal.
	refused := func(reason ...string) {
		t.Helper()
		want := panicmode.ReasonFrozen
		if len(reason) > 0 {
			want = reason[0]
		}
		rec := connectAs(gwLogin())
		expect(t, rec, http.StatusForbidden, "")
		if e := decode[gatewayapi.Error](t, rec); e.Code != gatewayapi.CodeAccessDenied || e.Reason != want {
			t.Fatalf("refusal: %s", rec.Body)
		}
	}
	freeze := func(s *session, body map[string]any) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, base+"/freezes", jsonOf(body))
	}

	// --- Targeted freeze of a member ---
	conn := open()
	if heartbeat(conn) {
		t.Fatal("terminate before any freeze")
	}
	// The heartbeat answer carries the installation's loss limit once one
	// is set (ADR-0047).
	lossLimit := func() *int {
		t.Helper()
		rec := gw.post("/connections/"+conn.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.HeartbeatResponse](t, rec).LossLimitSeconds
	}
	if l := lossLimit(); l == nil || *l != losslimit.Own {
		t.Fatalf("loss limit without a setting: %v", l)
	}
	sixty := 60
	if _, err := a.srv.Panic.SetSettings(ctx, panicmode.Settings{GatewayLossLimit: &sixty}, panicmode.Actor{}, nil); err != nil {
		t.Fatal(err)
	}
	if l := lossLimit(); l == nil || *l != 60 {
		t.Fatalf("loss limit: %v", l)
	}
	expect(t, freeze(eve, map[string]any{"scope": "user", "user_id": bob.ID, "reason": "stolen laptop"}), http.StatusForbidden, "")
	expect(t, freeze(bobC, map[string]any{"scope": "user", "user_id": bob.ID, "reason": "x"}), http.StatusForbidden, "")
	expect(t, freeze(alice, map[string]any{"scope": "user", "reason": "x"}), http.StatusBadRequest, "")
	expect(t, freeze(alice, map[string]any{"scope": "user", "user_id": uuid.New(), "reason": "x"}), http.StatusNotFound, "")
	expect(t, freeze(alice, map[string]any{"scope": "user", "user_id": bob.ID, "reason": "a\nb"}), http.StatusBadRequest, "")
	// Alice has no authenticator app: she may freeze without a code.
	rec = freeze(alice, map[string]any{"scope": "user", "user_id": bob.ID, "reason": "stolen laptop"})
	expect(t, rec, http.StatusCreated, "")
	userFreeze := decode[freezeBody](t, rec)
	if userFreeze.Scope != "user" || userFreeze.ConnectionsTerminated == nil || *userFreeze.ConnectionsTerminated != 1 ||
		userFreeze.SessionsRevoked == nil || *userFreeze.SessionsRevoked < 2 {
		t.Fatalf("freeze: %s", rec.Body)
	}
	expect(t, freeze(alice, map[string]any{"scope": "user", "user_id": bob.ID, "reason": "again"}), http.StatusConflict, "ALREADY_FROZEN")
	if !heartbeat(conn) {
		t.Fatal("the frozen user's connection goes on")
	}
	expect(t, bobC.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	refused()
	rec = eve.do(http.MethodGet, base+"/freezes?active=true", "")
	expect(t, rec, http.StatusOK, "")
	if list := decode[struct{ Items []freezeBody }](t, rec).Items; len(list) != 1 || list[0].Username != "bob" ||
		list[0].CreatedByUsername != "alice" {
		t.Fatalf("list: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, base+"/freezes", ""), http.StatusUnauthorized, "")

	// Lifting needs panic:lift and a second factor.
	lift := func(s *session, id uuid.UUID, code string) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, base+"/freezes/"+id.String()+"/lift", jsonOf(map[string]any{"reason": "laptop found", "code": code}))
	}
	expect(t, lift(eve, userFreeze.ID, "123456"), http.StatusForbidden, "")
	expect(t, lift(alice, userFreeze.ID, "123456"), http.StatusForbidden, "MFA_REQUIRED")
	aliceSecret := clock.enrol(t, alice)
	expect(t, lift(alice, userFreeze.ID, "000000"), http.StatusUnauthorized, "INVALID_CODE")
	rec = lift(alice, userFreeze.ID, clock.code(t, aliceSecret))
	expect(t, rec, http.StatusOK, "")
	if f := decode[freezeBody](t, rec); f.LiftedAt == nil || f.LiftMethod != "administrator" {
		t.Fatalf("lifted: %s", rec.Body)
	}
	expect(t, lift(alice, userFreeze.ID, clock.code(t, aliceSecret)), http.StatusConflict, "LIFTED")
	conn = open()

	// --- Targeted freeze of an asset: now Alice must give her code ---
	expect(t, freeze(alice, map[string]any{"scope": "asset", "asset_id": web01, "reason": "rootkit"}), http.StatusBadRequest, "")
	rec = freeze(alice, map[string]any{"scope": "asset", "asset_id": web01, "reason": "rootkit", "code": clock.code(t, aliceSecret)})
	expect(t, rec, http.StatusCreated, "")
	assetFreeze := decode[freezeBody](t, rec)
	if !heartbeat(conn) {
		t.Fatal("a connection to the frozen asset goes on")
	}
	refused(panicmode.ReasonAssetFrozen)
	// The console says it at once, for a terminal and for a database token.
	bobAgain := a.login("bob")
	expect(t, bobAgain.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`), http.StatusForbidden, "ASSET_FROZEN")
	expect(t, lift(alice, assetFreeze.ID, clock.code(t, aliceSecret)), http.StatusOK, "")

	// --- The quorum ---
	rootS, carl, dana := a.login("root"), a.login("carl"), a.login("dana")
	rootSecret, carlSecret, danaSecret := clock.enrol(t, rootS), clock.enrol(t, carl), clock.enrol(t, dana)
	rec = rootS.do(http.MethodGet, "/api/v1/panic/quorum", "")
	expect(t, rec, http.StatusOK, "")
	if q := decode[quorumBody](t, rec); q.Configured || q.Armed {
		t.Fatalf("quorum before: %s", rec.Body)
	}
	setQuorum := func(s *session, holders []uuid.UUID, threshold int, code string) *httptest.ResponseRecorder {
		return s.do(http.MethodPut, "/api/v1/panic/quorum", jsonOf(map[string]any{"holder_ids": holders, "threshold": threshold, "code": code}))
	}
	expect(t, setQuorum(alice, []uuid.UUID{carlU.ID, danaU.ID}, 2, clock.code(t, aliceSecret)), http.StatusForbidden, "")
	// Bob has no authenticator app: he cannot hold a key.
	expect(t, setQuorum(rootS, []uuid.UUID{carlU.ID, bob.ID}, 2, clock.code(t, rootSecret)), http.StatusBadRequest, "")
	expect(t, setQuorum(rootS, []uuid.UUID{carlU.ID, danaU.ID}, 3, clock.code(t, rootSecret)), http.StatusBadRequest, "")
	rec = setQuorum(rootS, []uuid.UUID{carlU.ID, danaU.ID}, 2, clock.code(t, rootSecret))
	expect(t, rec, http.StatusOK, "")
	if ch := decode[struct {
		Applied bool       `json:"applied"`
		Quorum  quorumBody `json:"quorum"`
	}](t, rec); !ch.Applied || ch.Quorum.Generation != 1 || ch.Quorum.Armed || len(ch.Quorum.Holders) != 2 {
		t.Fatalf("quorum: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, "/api/v1/panic/quorum", ""), http.StatusUnauthorized, "")
	expect(t, eve.do(http.MethodGet, "/api/v1/panic/quorum", ""), http.StatusForbidden, "")
	expect(t, carl.do(http.MethodGet, "/api/v1/panic/quorum", ""), http.StatusOK, "")
	genKey := func(s *session, secret string) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/api/v1/panic/quorum/key", `{"code":"`+clock.code(t, secret)+`"}`)
	}
	expect(t, genKey(rootS, rootSecret), http.StatusForbidden, "NOT_KEY_HOLDER")
	rec = genKey(carl, carlSecret)
	expect(t, rec, http.StatusCreated, "")
	carlKey := decode[struct{ Key string }](t, rec).Key
	if !strings.HasPrefix(carlKey, panicmode.KeyPrefix) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("key: %s", rec.Body)
	}
	expect(t, genKey(carl, carlSecret), http.StatusConflict, "KEY_EXISTS")
	rec = genKey(dana, danaSecret)
	expect(t, rec, http.StatusCreated, "")
	danaKey := decode[struct{ Key string }](t, rec).Key
	rec = rootS.do(http.MethodGet, "/api/v1/panic/quorum", "")
	if q := decode[quorumBody](t, rec); !q.Armed {
		t.Fatalf("not armed: %s", rec.Body)
	}
	// Armed: a change now waits for the holders.
	rec = setQuorum(rootS, []uuid.UUID{carlU.ID, danaU.ID}, 2, clock.code(t, rootSecret))
	expect(t, rec, http.StatusOK, "")
	if ch := decode[struct {
		Applied bool       `json:"applied"`
		Quorum  quorumBody `json:"quorum"`
	}](t, rec); ch.Applied || ch.Quorum.Proposal == nil || ch.Quorum.Generation != 1 {
		t.Fatalf("proposal: %s", rec.Body)
	}

	// --- The full freeze ---
	conn = open()
	expect(t, alice.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion"}`), http.StatusForbidden, "")
	rec = rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion on the bastion"}`)
	expect(t, rec, http.StatusCreated, "")
	full := decode[freezeBody](t, rec)
	if full.Scope != "installation" || *full.ConnectionsTerminated != 1 {
		t.Fatalf("full freeze: %s", rec.Body)
	}
	expect(t, rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"again"}`), http.StatusConflict, "ALREADY_FROZEN")
	if !heartbeat(conn) {
		t.Fatal("a connection goes on under the full freeze")
	}
	refused()
	// Everybody else was signed out; the console is read-only.
	expect(t, alice.do(http.MethodGet, "/api/v1/auth/session", ""), http.StatusUnauthorized, "")
	expect(t, rita.do(http.MethodGet, "/api/v1/panic", ""), http.StatusOK, "")
	alice = a.loginState(t, "alice", "verify")
	rec = alice.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+clock.code(t, aliceSecret)+`"}`)
	expect(t, rec, http.StatusOK, "")
	alice.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	rec = alice.do(http.MethodGet, "/api/v1/panic", "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["frozen"] != true || st["freeze"] != nil {
		t.Fatalf("status for alice: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, base+"/assets", ""), http.StatusOK, "")
	expect(t, alice.do(http.MethodPost, base+"/assets", `{"name":"web-02","address":"10.0.0.2","platform":"linux","protocols":[{"name":"ssh","port":22}]}`),
		http.StatusLocked, "FROZEN")
	expect(t, freeze(alice, map[string]any{"scope": "organization", "reason": "x", "code": clock.code(t, aliceSecret)}), http.StatusLocked, "FROZEN")
	rootS = a.loginState(t, "root", "verify")
	rec = rootS.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+clock.code(t, rootSecret)+`"}`)
	expect(t, rec, http.StatusOK, "")
	rootS.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	expect(t, setQuorum(rootS, []uuid.UUID{carlU.ID, danaU.ID}, 2, clock.code(t, rootSecret)), http.StatusLocked, "FROZEN")
	rec = rootS.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[map[string]any](t, rec); st["freeze"] == nil {
		t.Fatalf("status for root: %s", rec.Body)
	}

	// --- The lift: two holders, each with their key and their code ---
	signIn := func(name, secret string) *session {
		s := a.loginState(t, name, "verify")
		rec := s.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+clock.code(t, secret)+`"}`)
		expect(t, rec, http.StatusOK, "")
		s.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
		return s
	}
	carl, dana = signIn("carl", carlSecret), signIn("dana", danaSecret)
	present := func(s *session, purpose, key, secret string) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/api/v1/panic/presentations",
			jsonOf(map[string]any{"purpose": purpose, "key": key, "code": clock.code(t, secret), "reason": "contained"}))
	}
	// No rekey while frozen: it would void the keys that lift the freeze.
	expect(t, present(carl, "rekey", carlKey, carlSecret), http.StatusLocked, "FROZEN")
	expect(t, present(carl, "lift", danaKey, carlSecret), http.StatusForbidden, "INVALID_KEY")
	expect(t, present(rootS, "lift", carlKey, rootSecret), http.StatusForbidden, "NOT_KEY_HOLDER")
	rec = present(carl, "lift", strings.ToLower(carlKey), carlSecret)
	expect(t, rec, http.StatusOK, "")
	if p := decode[progressBody](t, rec); p.Done || len(p.Presented) != 1 || p.Threshold != 2 {
		t.Fatalf("progress: %s", rec.Body)
	}
	// The same holder again does not count twice.
	rec = present(carl, "lift", carlKey, carlSecret)
	if p := decode[progressBody](t, rec); p.Done || len(p.Presented) != 1 {
		t.Fatalf("progress again: %s", rec.Body)
	}
	rec = present(dana, "lift", danaKey, danaSecret)
	expect(t, rec, http.StatusOK, "")
	if p := decode[progressBody](t, rec); !p.Done || len(p.Presented) != 2 {
		t.Fatalf("lifted: %s", rec.Body)
	}
	rec = alice.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[map[string]any](t, rec); st["frozen"] != false {
		t.Fatalf("still frozen: %s", rec.Body)
	}
	expect(t, present(dana, "lift", danaKey, danaSecret), http.StatusConflict, "NOTHING_PENDING")
	conn = open()
	if heartbeat(conn) {
		t.Fatal("terminate after the lift")
	}
	rec = rootS.do(http.MethodGet, "/api/v1/panic/freezes", "")
	expect(t, rec, http.StatusOK, "")
	if list := decode[struct{ Items []freezeBody }](t, rec).Items; len(list) != 1 || list[0].LiftMethod != "quorum" {
		t.Fatalf("history: %s", rec.Body)
	}

	// --- The change waiting since before the freeze, approved by both ---
	expect(t, present(carl, "rekey", carlKey, carlSecret), http.StatusOK, "")
	rec = present(dana, "rekey", danaKey, danaSecret)
	expect(t, rec, http.StatusOK, "")
	if p := decode[progressBody](t, rec); !p.Done {
		t.Fatalf("rekey: %s", rec.Body)
	}
	rec = rootS.do(http.MethodGet, "/api/v1/panic/quorum", "")
	if q := decode[quorumBody](t, rec); q.Generation != 2 || q.Armed || q.Proposal != nil {
		t.Fatalf("after rekey: %s", rec.Body)
	}
	// The old keys belong to the old generation.
	expect(t, genKey(carl, carlSecret), http.StatusCreated, "")
	// The new generation is not armed yet, but a quorum was armed before:
	// the administrator alone still only proposes.
	rec = setQuorum(rootS, []uuid.UUID{carlU.ID, danaU.ID}, 2, clock.code(t, rootSecret))
	expect(t, rec, http.StatusOK, "")
	if ch := decode[map[string]any](t, rec); ch["applied"] != false {
		t.Fatalf("change after a rekey applied without approval: %s", rec.Body)
	}

	// --- Break-glass: freeze and lift from the server ---
	p := panicmode.New(a.db)
	res, err := panicCommand(ctx, p, "freeze", "console unreachable")
	if err != nil || res["frozen"] != true {
		t.Fatalf("break-glass freeze: %v %v", res, err)
	}
	if !heartbeat(conn) {
		t.Fatal("a connection goes on after the break-glass freeze")
	}
	if _, err := panicCommand(ctx, p, "lift", "drill over"); err != nil {
		t.Fatal(err)
	}
	if res, err := panicCommand(ctx, p, "status", ""); err != nil || res["frozen"] != false {
		t.Fatalf("status: %v %v", res, err)
	}

	// The audit trail: freezes and lifts in their organizations.
	count := func(org uuid.UUID, schema string) int {
		recs, _, err := audit.List(ctx, a.db, org, 0, 500)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range recs {
			var env audit.Envelope
			if err := json.Unmarshal(r.Envelope, &env); err != nil {
				t.Fatal(err)
			}
			if env.Schema == schema {
				n++
			}
		}
		return n
	}
	if n := count(acme.ID, panicmode.Frozen); n != 2 {
		t.Fatalf("%d targeted freezes audited", n)
	}
	if n := count(store.SystemOrgID, panicmode.Frozen); n != 2 {
		t.Fatalf("%d full freezes audited", n)
	}
	if n := count(store.SystemOrgID, panicmode.Lifted); n != 2 {
		t.Fatalf("%d full lifts audited", n)
	}
	if n := count(store.SystemOrgID, panicmode.KeyPresented); n < 6 {
		t.Fatalf("%d presentations audited", n)
	}
	if n := count(store.SystemOrgID, panicmode.QuorumChanged); n != 2 {
		t.Fatalf("%d quorum changes audited", n)
	}
}
