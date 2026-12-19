// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestLaunchCodes covers the codes of the BastionOS client (ADR-0130):
// asked for by a member with access, redeemed once, publicly, while the
// session that asked is open, for a native ticket or a database token that
// the gateways redeem as any other.
func TestLaunchCodes(t *testing.T) {
	a := newTestAPI(t)
	a.databaseProtocols()
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "carol", "")
	alice, bobC, carol := a.login("alice"), a.login("bob"), a.login("carol")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	appRO := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	for _, acc := range []struct {
		id  [16]byte
		pwd string
	}{{root, "target password"}, {appRO, "database password"}} {
		if _, err := inv.SetSecret(ctx, v, acme.ID, acc.id, inventory.Secret{Password: acc.pwd}); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"bob","effect":"allow","protocols":["ssh","postgresql"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`","`+pg.String()+`"]}}`),
		http.StatusCreated, "")

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	a.srv.SSHPublicHost, a.srv.SSHPublicPort = "bastion.example", 2222
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	codes := base + "/launch-codes"
	create := func(s *session, body string) *httptest.ResponseRecorder { return s.do(http.MethodPost, codes, body) }
	redeem := func(code string) *httptest.ResponseRecorder {
		return a.do(nil, http.MethodPost, "/api/v1/launch-codes/redeem", `{"code":"`+code+`"}`, nil)
	}

	// Only what the access policies allow, and only a kind the asset offers.
	expect(t, create(bobC, `{"account":"root","asset":"web-01","kind":"telnet"}`), http.StatusBadRequest, "")
	expect(t, create(bobC, `{"account":"nobody","asset":"web-01","kind":"ssh"}`), http.StatusNotFound, "")
	expect(t, create(bobC, `{"account":"root","asset":"web-01","kind":"rdp"}`), http.StatusConflict, "NOT_LAUNCHABLE")
	expect(t, create(bobC, `{"account":"root","asset":"web-01","kind":"sftp"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, create(carol, `{"account":"root","asset":"web-01","kind":"ssh"}`), http.StatusForbidden, "ACCESS_DENIED")

	// A terminal: the code turns into a native ticket of five minutes for
	// the SSH gateway, given as the login name.
	rec = create(bobC, `{"account":"root","asset":"WEB-01","kind":"ssh"}`)
	expect(t, rec, http.StatusCreated, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
	}
	lc := decode[apigen.LaunchCode](t, rec)
	if !strings.HasPrefix(lc.Code, connect.LaunchCodePrefix) || lc.Protocol != "ssh" || lc.AssetName != "web-01" || lc.AccountUsername != "root" ||
		time.Until(lc.ExpiresAt) > connect.LaunchCodeTTL {
		t.Fatalf("code %+v", lc)
	}
	rec = redeem(lc.Code)
	expect(t, rec, http.StatusOK, "")
	l := decode[apigen.Launch](t, rec)
	if l.Kind != apigen.LaunchKindSsh || l.User != "bob" || l.Host == nil || *l.Host != "bastion.example" || l.Port != 2222 || len(l.Username) != 64 ||
		l.Password != nil || time.Until(l.ExpiresAt) < 4*time.Minute {
		t.Fatalf("launch %+v", l)
	}
	expect(t, redeem(lc.Code), http.StatusUnauthorized, "UNAUTHENTICATED") // used
	expect(t, redeem("blc_nonsense"), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, redeem(lc.Code[:len(lc.Code)-2]+"AA"), http.StatusUnauthorized, "UNAUTHENTICATED")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: l.Username, EnforcesActions: true, Modes: true})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.AccountID != root || g.Mode != connect.ModeSSH {
		t.Fatalf("grant %+v", g)
	}

	// A database client: a token of one hour, with the client's user name.
	rec = create(bobC, `{"account":"app_ro","asset":"pg-prod","kind":"database"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = redeem(decode[apigen.LaunchCode](t, rec).Code)
	expect(t, rec, http.StatusOK, "")
	l = decode[apigen.Launch](t, rec)
	if l.Protocol != "postgresql" || l.Username != "bob#app_ro@pg-prod" || l.Password == nil || !strings.HasPrefix(*l.Password, connect.DatabaseTokenPrefix) ||
		time.Until(l.ExpiresAt) > connect.DatabaseTokenMin {
		t.Fatalf("database launch %+v", l)
	}

	// An expired code is refused.
	conns.SetNow(func() time.Time { return time.Now().Add(-2 * time.Minute) })
	rec = create(bobC, `{"account":"root","asset":"web-01","kind":"ssh"}`)
	conns.SetNow(time.Now)
	expect(t, rec, http.StatusCreated, "")
	expect(t, redeem(decode[apigen.LaunchCode](t, rec).Code), http.StatusUnauthorized, "UNAUTHENTICATED")

	// The access was withdrawn between the code and its use: refused.
	rec = create(bobC, `{"account":"root","asset":"web-01","kind":"ssh"}`)
	expect(t, rec, http.StatusCreated, "")
	withdrawn := decode[apigen.LaunchCode](t, rec).Code
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"deny bob","effect":"deny","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, redeem(withdrawn), http.StatusForbidden, "ACCESS_DENIED")

	// A code dies with the session that asked for it.
	rec = create(bobC, `{"account":"app_ro","asset":"pg-prod","kind":"database"}`)
	expect(t, rec, http.StatusCreated, "")
	late := decode[apigen.LaunchCode](t, rec).Code
	expect(t, bobC.do(http.MethodPost, "/api/v1/auth/logout", ""), http.StatusNoContent, "")
	expect(t, redeem(late), http.StatusUnauthorized, "UNAUTHENTICATED")
}
