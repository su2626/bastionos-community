// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// fakeBao is an OpenBao that seals, and unseals with two of its keys.
type fakeBao struct {
	mu       sync.Mutex
	sealed   bool
	partial  bool // another node is open
	self     bool // opens by itself
	seals    int
	progress int
	sealErr  error
	keys     []string // unseal keys received
	during   func()   // runs while it seals
}

func (f *fakeBao) Seal(context.Context) error {
	if f.during != nil {
		f.during()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sealErr != nil {
		return f.sealErr
	}
	f.sealed, f.progress = true, 0
	f.seals++
	return nil
}

func (f *fakeBao) CanSeal(context.Context) (bool, error) { return true, nil }

func (f *fakeBao) SealStatus(context.Context) (openbao.SealStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return openbao.SealStatus{Sealed: f.sealed, Partial: f.partial, SelfUnsealing: f.self, Progress: f.progress, Threshold: 2}, nil
}

func (f *fakeBao) Unseal(_ context.Context, key string) (openbao.SealStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, key)
	if key == "wrong" {
		return openbao.SealStatus{}, &openbao.StatusError{Code: http.StatusBadRequest}
	}
	if f.sealed {
		if f.progress++; f.progress >= 2 {
			f.sealed, f.progress = false, 0
		}
	}
	return openbao.SealStatus{Sealed: f.sealed, Progress: f.progress, Threshold: 2}, nil
}

type settingsBody struct {
	GatewayLossLimitSeconds *int   `json:"gateway_loss_limit_seconds"`
	OpenBaoSealAllowed      bool   `json:"openbao_seal_allowed"`
	OpenBaoConfigured       bool   `json:"openbao_configured"`
	OpenBaoSealPermitted    *bool  `json:"openbao_seal_permitted"`
	OpenBaoSealRefusal      string `json:"openbao_seal_refusal"`
	OpenBaoSelfUnsealing    bool   `json:"openbao_self_unsealing"`
	UpdatedByUsername       string `json:"updated_by_username"`
}

type panicStatusBody struct {
	Frozen  bool `json:"frozen"`
	OpenBao *struct {
		Configured  bool  `json:"configured"`
		SealAllowed bool  `json:"seal_allowed"`
		Sealed      *bool `json:"sealed"`
		Partly      bool  `json:"partly_sealed"`
		Self        bool  `json:"self_unsealing"`
		Progress    *int  `json:"progress"`
		Threshold   *int  `json:"threshold"`
	} `json:"openbao"`
}

// TestPanicOpenBaoAndSettings covers ADR-0047: the installation settings,
// the full freeze that also seals OpenBao, and unsealing from the console.
func TestPanicOpenBaoAndSettings(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	clock := &totpClock{now: time.Now().UTC()}
	// Seeds sealed by the local key (the default): OpenBao is not needed
	// to sign in.
	local, err := mfa.NewLocalSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a.srv.MFA = mfa.New(a.db, local)
	a.srv.MFA.SetNow(clock.get)
	a.srv.Panic = panicmode.New(a.db)
	bao := &fakeBao{}
	a.srv.OpenBao = bao

	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "rita", authz.RoleOrgResponder)
	a.user(store.SystemOrgID, "nobody", "")
	root, rita, nobody := a.login("root"), a.login("rita"), a.login("nobody")
	rootSecret := clock.enrol(t, root)

	// --- Settings: read by those who see panic mode, changed with a code ---
	const settings = "/api/v1/installation/settings"
	expect(t, nobody.do(http.MethodGet, settings, ""), http.StatusForbidden, "")
	rec := rita.do(http.MethodGet, settings, "")
	expect(t, rec, http.StatusOK, "")
	if st := decode[settingsBody](t, rec); st.GatewayLossLimitSeconds != nil || st.OpenBaoSealAllowed || !st.OpenBaoConfigured ||
		st.OpenBaoSealPermitted == nil || !*st.OpenBaoSealPermitted {
		t.Fatalf("default settings: %s", rec.Body)
	}
	put := func(s *session, body map[string]any) *httptest.ResponseRecorder {
		return s.do(http.MethodPut, settings, jsonOf(body))
	}
	expect(t, put(rita, map[string]any{"openbao_seal_allowed": true, "code": "123456"}), http.StatusForbidden, "")
	expect(t, put(root, map[string]any{"openbao_seal_allowed": false, "gateway_loss_limit_seconds": 10, "code": clock.code(t, rootSecret)}),
		http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, put(root, map[string]any{"openbao_seal_allowed": false, "gateway_loss_limit_seconds": 120, "code": "000000"}),
		http.StatusUnauthorized, "INVALID_CODE")
	rec = put(root, map[string]any{"openbao_seal_allowed": false, "gateway_loss_limit_seconds": 120, "code": clock.code(t, rootSecret)})
	expect(t, rec, http.StatusOK, "")
	if st := decode[settingsBody](t, rec); st.GatewayLossLimitSeconds == nil || *st.GatewayLossLimitSeconds != 120 || st.UpdatedByUsername != "root" {
		t.Fatalf("settings: %s", rec.Body)
	}
	if l, err := a.srv.Panic.GatewayLossLimit(ctx); err != nil || l == nil || *l != 120 {
		t.Fatalf("loss limit for the gateways: %v %v", l, err)
	}
	ev := a.auditEvents(root, store.SystemOrgID).find(panicmode.SettingsChanged, "", "")
	if ev == nil || ev.Data["gateway_loss_limit_seconds"] == nil || ev.Data["openbao_seal_allowed"] != nil {
		t.Fatalf("settings event: %+v", ev)
	}

	// --- Sealing is refused until the setting allows it ---
	expect(t, rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion","openbao":"seal"}`), http.StatusConflict, "SEAL_NOT_ALLOWED")
	rec = rita.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); st.Frozen || st.OpenBao == nil || st.OpenBao.SealAllowed || *st.OpenBao.Sealed {
		t.Fatalf("status before: %s", rec.Body)
	}
	// Nobody else learns about OpenBao.
	rec = nobody.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); st.OpenBao != nil {
		t.Fatalf("status for nobody: %s", rec.Body)
	}
	// Second factors kept in OpenBao: sealing would lock everyone out.
	a.srv.OpenBaoSealRefusal = "second factors are in OpenBao"
	expect(t, put(root, map[string]any{"openbao_seal_allowed": true, "code": clock.code(t, rootSecret)}), http.StatusConflict, "SEAL_NOT_ALLOWED")
	a.srv.OpenBaoSealRefusal = ""
	// A seed sealed by Transit before a switch to the local key still
	// needs OpenBao: refused too, and said in the settings.
	var seed string
	sql := func(q string, args ...any) {
		t.Helper()
		if err := a.db.InSystem(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT seed_ciphertext FROM user_totp t JOIN users u ON u.id = t.user_id WHERE u.username = 'root'").Scan(&seed)
	}); err != nil {
		t.Fatal(err)
	}
	const rootSeed = "UPDATE user_totp SET seed_ciphertext = $1 WHERE user_id = (SELECT id FROM users WHERE username = 'root')"
	sql(rootSeed, "vault:v1:old")
	expect(t, put(root, map[string]any{"openbao_seal_allowed": true, "code": clock.code(t, rootSecret)}), http.StatusConflict, "SEAL_NOT_ALLOWED")
	rec = rita.do(http.MethodGet, settings, "")
	if st := decode[settingsBody](t, rec); !strings.Contains(st.OpenBaoSealRefusal, "1 authenticator app") {
		t.Fatalf("refusal for seeds in OpenBao: %s", rec.Body)
	}
	sql(rootSeed, seed)
	expect(t, put(root, map[string]any{"openbao_seal_allowed": true, "gateway_loss_limit_seconds": 120, "code": clock.code(t, rootSecret)}),
		http.StatusOK, "")

	// --- A seal that fails does not undo the freeze ---
	bao.sealErr = errors.New("HTTP 403: Forbidden")
	rec = rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion","openbao":"seal"}`)
	expect(t, rec, http.StatusCreated, "")
	if f := decode[map[string]any](t, rec); f["openbao"] != "seal_failed" || f["openbao_error"] != "HTTP 403: Forbidden" {
		t.Fatalf("failed seal: %s", rec.Body)
	}
	rec = rita.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); !st.Frozen || *st.OpenBao.Sealed {
		t.Fatalf("status after a failed seal: %s", rec.Body)
	}
	// Settings do not change while frozen.
	root = a.loginState(t, "root", "verify")
	rec = root.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+clock.code(t, rootSecret)+`"}`)
	expect(t, rec, http.StatusOK, "")
	root.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	expect(t, put(root, map[string]any{"openbao_seal_allowed": false, "code": clock.code(t, rootSecret)}), http.StatusLocked, "FROZEN")
	if _, err := a.srv.Panic.LiftInstallationBreakGlass(ctx, "test"); err != nil {
		t.Fatal(err)
	}

	// --- The full freeze that seals OpenBao ---
	bao.sealErr = nil
	rec = rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion again","openbao":"seal"}`)
	expect(t, rec, http.StatusCreated, "")
	if f := decode[map[string]any](t, rec); f["openbao"] != "sealed" || f["openbao_error"] != nil {
		t.Fatalf("seal: %s", rec.Body)
	}
	rec = rita.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); !st.Frozen || !*st.OpenBao.Sealed || *st.OpenBao.Threshold != 2 {
		t.Fatalf("status sealed: %s", rec.Body)
	}

	// --- Unsealing from the console, while still frozen ---
	nobody = a.login("nobody")
	const unseal = "/api/v1/panic/openbao/unseal"
	expect(t, nobody.do(http.MethodPost, unseal, `{"key":"k1"}`), http.StatusForbidden, "")
	expect(t, rita.do(http.MethodPost, unseal, `{"key":"wrong"}`), http.StatusBadRequest, "INVALID_KEY")
	rec = rita.do(http.MethodPost, unseal, `{"key":" k1 "}`)
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["sealed"] != true || st["progress"] != float64(1) {
		t.Fatalf("first key: %s", rec.Body)
	}
	rec = rita.do(http.MethodPost, unseal, `{"key":"k2"}`)
	expect(t, rec, http.StatusOK, "")
	if st := decode[map[string]any](t, rec); st["sealed"] != false {
		t.Fatalf("second key: %s", rec.Body)
	}
	if len(bao.keys) != 3 || bao.keys[1] != "k1" {
		t.Fatalf("keys sent to OpenBao: %q", bao.keys)
	}
	rec = rita.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); !st.Frozen || *st.OpenBao.Sealed {
		t.Fatalf("status unsealed: %s", rec.Body)
	}

	// --- The audit trail says what happened to OpenBao, never a key ---
	if _, err := a.srv.Panic.LiftInstallationBreakGlass(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	root = a.loginState(t, "root", "verify")
	rec = root.do(http.MethodPost, "/api/v1/auth/mfa/verify", `{"code":"`+clock.code(t, rootSecret)+`"}`)
	expect(t, rec, http.StatusOK, "")
	root.rotate(t, rec, decode[sessionBody](t, rec).CSRF)
	page := a.auditEvents(root, store.SystemOrgID)
	frozen, applied, unsealed := page.find(panicmode.Frozen, "", ""), page.find(panicmode.FreezeApplied, "", ""), page.find(panicmode.OpenBaoUnseal, "", "")
	if frozen == nil || frozen.Data["openbao"] != "seal" || applied == nil || applied.Data["openbao"] != "sealed" {
		t.Fatalf("freeze events: %+v %+v", frozen, applied)
	}
	if unsealed == nil || unsealed.Data["sealed"] != false {
		t.Fatalf("unseal event: %+v", unsealed)
	}
	attempts := 0
	for _, it := range page.Items {
		if it.Envelope.Schema != panicmode.OpenBaoUnseal {
			continue
		}
		attempts++
		for _, v := range it.Envelope.Data {
			if s, ok := v.(string); ok && (s == "k1" || s == "k2" || s == "wrong") {
				t.Fatalf("an unseal key in the audit trail: %+v", it.Envelope.Data)
			}
		}
	}
	if attempts != 3 {
		t.Fatalf("unseal attempts audited: %d", attempts)
	}
}

// TestPanicOpenBaoBundled: the bundled OpenBao opens by itself at each start.
// It is sealed as another one, and sealed again if it opens while the freeze
// lasts, never after the lift nor for a freeze of BastionOS alone.
func TestPanicOpenBaoBundled(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.srv.Panic = panicmode.New(a.db)
	bao := &fakeBao{self: true}
	a.srv.OpenBao = bao
	a.user(store.SystemOrgID, "rita", authz.RoleOrgResponder)
	rita := a.login("rita")
	if err := a.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE installation_settings SET openbao_seal_allowed = true")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	reopen := func() {
		bao.mu.Lock()
		bao.sealed = false
		bao.mu.Unlock()
	}
	lift := func() {
		t.Helper()
		if _, err := a.srv.Panic.LiftInstallationBreakGlass(ctx, "test"); err != nil {
			t.Fatal(err)
		}
	}

	expect(t, rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion"}`), http.StatusCreated, "")
	a.srv.KeepSealedOnce(ctx)
	if bao.seals != 0 {
		t.Fatal("sealed by a freeze of BastionOS alone")
	}
	lift()

	rita = a.login("rita")
	rec := rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion","openbao":"seal"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = rita.do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); !st.Frozen || !*st.OpenBao.Sealed || !st.OpenBao.Self || bao.seals != 1 {
		t.Fatalf("bundled: %s", rec.Body)
	}
	a.srv.KeepSealedOnce(ctx) // still sealed: nothing to do
	reopen()
	a.srv.KeepSealedOnce(ctx)
	if bao.seals != 2 || !bao.sealed {
		t.Fatalf("not sealed again: %d", bao.seals)
	}
	lift()
	reopen()
	a.srv.KeepSealedOnce(ctx)
	if bao.sealed {
		t.Fatal("sealed after the lift")
	}
}

// TestPanicOpenBaoPartlySealed: one node sealed is not OpenBao sealed.
func TestPanicOpenBaoPartlySealed(t *testing.T) {
	a := newTestAPI(t)
	a.srv.Panic = panicmode.New(a.db)
	a.srv.OpenBao = &fakeBao{sealed: true, partial: true}
	a.user(store.SystemOrgID, "rita", authz.RoleOrgResponder)
	rec := a.login("rita").do(http.MethodGet, "/api/v1/panic", "")
	if st := decode[panicStatusBody](t, rec); st.OpenBao == nil || *st.OpenBao.Sealed || !st.OpenBao.Partly {
		t.Fatalf("partly sealed: %s", rec.Body)
	}
}

// TestPanicOpenBaoCountsConnections: sealing takes seconds, in which the
// gateways end the connections; the freeze still counts and records them.
func TestPanicOpenBaoCountsConnections(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.srv.Panic = panicmode.New(a.db)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(store.SystemOrgID, "rita", authz.RoleOrgResponder)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	alice, rita := a.login("alice"), a.login("rita")
	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	asset := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+asset.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+asset.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		LossLimit: a.srv.Panic.GatewayLossLimit, Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session,
		Account: "root", Asset: "web-01", Protocol: "ssh", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	id := decode[gatewayapi.Grant](t, rec).ID
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	marked := false
	a.srv.OpenBao = &fakeBao{during: func() {
		for end := time.Now().Add(5 * time.Second); !marked && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			_ = a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, "SELECT terminate_requested_at IS NOT NULL FROM connections WHERE id = $1", id).Scan(&marked)
			})
		}
	}}
	if err := a.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE installation_settings SET openbao_seal_allowed = true")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec = rita.do(http.MethodPost, "/api/v1/panic/freeze", `{"reason":"intrusion","openbao":"seal"}`)
	expect(t, rec, http.StatusCreated, "")
	if f := decode[freezeBody](t, rec); !marked || f.ConnectionsTerminated == nil || *f.ConnectionsTerminated != 1 {
		t.Fatalf("marked while OpenBao seals: %v; %s", marked, rec.Body)
	}
}
