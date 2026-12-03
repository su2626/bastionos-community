// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/o5logon"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

const dbGateway = "spiffe://bastionos/gateway/db/gw-0"

// TestDatabaseTokens covers the connection tokens of database clients
// (ADR-0032): issued in the console to a member with access, given by the
// client as its password, redeemed by the database gateway for each
// connection, revoked by their owner.
func TestDatabaseTokens(t *testing.T) {
	a := newTestAPI(t)
	a.databaseProtocols()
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
	carolU := a.user(acme.ID, "carol", "")
	a.user(beta.ID, "zed", authz.RoleOrgAdmin)
	alice, bobC, carol, zed := a.login("alice"), a.login("bob"), a.login("carol"), a.login("zed")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"pg-prod","address":"10.0.0.5","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	pg := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+pg.String()+"/accounts", `{"username":"app_ro","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	appRO := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`), http.StatusCreated, "")
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, appRO, inventory.Secret{Password: "database password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"db","effect":"allow","protocols":["postgresql","ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`","`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	// carol may only download: no database session for her.
	files := func(actions string) string {
		return `{"name":"files","effect":"allow","actions":[` + actions + `],"subjects":{"users":["` + carolU.ID.String() + `"]},"targets":{"assets":["` + pg.String() + `"]}}`
	}
	rec = alice.do(http.MethodPost, base+"/access-policies", files(`"download"`))
	expect(t, rec, http.StatusCreated, "")
	filesPolicy := base + "/access-policies/" + decodeID(t, rec.Body.String()).String()

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	peer := dbGateway
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	tokens := base + "/database-tokens"
	type token struct {
		ID        uuid.UUID `json:"id"`
		Token     string    `json:"token"`
		AccountID uuid.UUID `json:"account_id"`
		Protocol  string    `json:"protocol"`
		Port      int       `json:"port"`
		UserName  string    `json:"user_name"`
		Gateway   struct {
			Port          int     `json:"port"`
			CaCertificate *string `json:"ca_certificate"`
		} `json:"gateway"`
		ExpiresAt  time.Time  `json:"expires_at"`
		RevokedAt  *time.Time `json:"revoked_at"`
		LastUsedAt *time.Time `json:"last_used_at"`
	}
	issue := func(s *session, body string) token {
		t.Helper()
		rec := s.do(http.MethodPost, tokens, body)
		expect(t, rec, http.StatusCreated, "")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
		}
		return decode[token](t, rec)
	}
	open := func(secret, user string) *httptest.ResponseRecorder {
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: secret, User: user, Protocol: "postgresql", ClientAddress: "192.0.2.20"})
	}

	// Only what the access policies allow, on a database, in the caller's organizations.
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"root","asset":"web-01"}`), http.StatusConflict, "NOT_A_DATABASE")
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"nobody","asset":"pg-prod"}`), http.StatusNotFound, "")
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"app_ro","asset":"pg-prod","ttl_minutes":30}`), http.StatusBadRequest, "")
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"app_ro","asset":"pg-prod","ttl_minutes":1441}`), http.StatusBadRequest, "")
	expect(t, carol.do(http.MethodPost, tokens, `{"account":"app_ro","asset":"pg-prod"}`), http.StatusForbidden, "ACCESS_DENIED")
	expect(t, zed.do(http.MethodPost, tokens, `{"account":"app_ro","asset":"pg-prod"}`), http.StatusNotFound, "")

	tk := issue(bobC, `{"account":"app_ro","asset":"PG-PROD"}`)
	if !strings.HasPrefix(tk.Token, connect.DatabaseTokenPrefix) || tk.AccountID != appRO || tk.Protocol != "postgresql" || tk.Port != 5432 ||
		tk.UserName != "bob#app_ro@pg-prod" || tk.Gateway.Port != 15432 || time.Until(tk.ExpiresAt) < 7*time.Hour || time.Until(tk.ExpiresAt) > 8*time.Hour {
		t.Fatalf("token: %+v", tk)
	}

	// The console lists bob's databases apart from his SSH targets.
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=postgresql", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"pg-prod"`) || !strings.Contains(b, `"ssh_port":5432`) || strings.Contains(b, "web-01") {
		t.Fatalf("database targets: %s", b)
	}
	rec = bobC.do(http.MethodGet, base+"/my-targets", "")
	if b := rec.Body.String(); !strings.Contains(b, "web-01") || strings.Contains(b, "pg-prod") {
		t.Fatalf("ssh targets: %s", b)
	}
	expect(t, bobC.do(http.MethodGet, base+"/my-targets?protocol=gopher", ""), http.StatusBadRequest, "")

	// Only the database gateway redeems tokens.
	peer = sshGateway
	expect(t, open(tk.Token, tk.UserName), http.StatusForbidden, "FORBIDDEN")
	peer = dbGateway
	expect(t, gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.20"}), http.StatusForbidden, "FORBIDDEN")

	// The token opens connections for bob, as many as the client needs;
	// the asset's case does not matter, the user name must match.
	for _, user := range []string{"bob#app_ro@pg-prod", "bob#app_ro@PG-Prod"} {
		rec = open(tk.Token, user)
		expect(t, rec, http.StatusOK, "")
		g := decode[gatewayapi.Grant](t, rec)
		if g.AccountID != appRO || g.Port != 5432 || g.Username != "app_ro" || g.Credential.Token == "" || g.Address != "10.0.0.5" {
			t.Fatalf("grant: %+v", g)
		}
		var user uuid.UUID
		var protocol, gateway string
		if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT user_id, protocol, gateway FROM connections WHERE org_id = $1 AND id = $2", acme.ID, g.ID).Scan(&user, &protocol, &gateway)
		}); err != nil || user != bob.ID || protocol != "postgresql" || gateway != dbGateway {
			t.Fatalf("connection %v %s %s %v", user, protocol, gateway, err)
		}
	}
	for _, user := range []string{"alice#app_ro@pg-prod", "bob#APP_RO@pg-prod", "bob#app_ro@web-01", ""} {
		if rec := open(tk.Token, user); rec.Code == http.StatusOK {
			t.Fatalf("user %q accepted", user)
		}
	}

	// MySQL and MariaDB (ADR-0033): the same tokens, the gateway's MySQL
	// port, and a connection only through the asset's own protocol.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"maria","address":"10.0.0.7","platform":"mariadb"}`)
	expect(t, rec, http.StatusCreated, "")
	maria := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+maria.String()+"/accounts", `{"username":"shop","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	shop := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, shop, inventory.Secret{Password: "mariadb password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"maria","effect":"allow","protocols":["mysql"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+maria.String()+`"]}}`),
		http.StatusCreated, "")
	my := issue(bobC, `{"account":"shop","asset":"maria"}`)
	if my.Protocol != "mysql" || my.Port != 3306 || my.Gateway.Port != 13306 || my.UserName != "bob#shop@maria" {
		t.Fatalf("mysql token: %+v", my)
	}
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: my.Token, User: my.UserName, Protocol: "mysql", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.AccountID != shop || g.Port != 3306 || g.Username != "shop" || g.Address != "10.0.0.7" {
		t.Fatalf("mysql grant: %+v", g)
	}
	if rec := open(my.Token, my.UserName); rec.Code == http.StatusOK {
		t.Fatal("a MariaDB account opened through the PostgreSQL listener")
	}
	if rec := gw.post("/database", gatewayapi.DatabaseRequest{Token: tk.Token, User: tk.UserName, Protocol: "mysql", ClientAddress: "192.0.2.20"}); rec.Code == http.StatusOK {
		t.Fatal("a PostgreSQL account opened through the MySQL listener")
	}
	expect(t, gw.post("/database", gatewayapi.DatabaseRequest{Token: my.Token, User: my.UserName, Protocol: "ssh", ClientAddress: "192.0.2.20"}), http.StatusBadRequest, "")
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=mysql", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"maria"`) || !strings.Contains(b, `"ssh_port":3306`) || strings.Contains(b, "pg-prod") {
		t.Fatalf("mysql targets: %s", b)
	}
	// Redis and Valkey (ADR-0060): the same tokens, the gateway's Redis
	// port, and commands recorded with their own source.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"cache","address":"10.0.0.8","platform":"redis"}`)
	expect(t, rec, http.StatusCreated, "")
	cache := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+cache.String()+"/accounts", `{"username":"default","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	def := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, def, inventory.Secret{Password: "redis password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"cache","effect":"allow","protocols":["redis"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+cache.String()+`"]}}`),
		http.StatusCreated, "")
	rd := issue(bobC, `{"account":"default","asset":"cache"}`)
	if rd.Protocol != "redis" || rd.Port != 6379 || rd.Gateway.Port != 16379 || rd.UserName != "bob#default@cache" {
		t.Fatalf("redis token: %+v", rd)
	}
	if rec := gw.post("/database", gatewayapi.DatabaseRequest{Token: rd.Token, User: rd.UserName, Protocol: "mysql", ClientAddress: "192.0.2.20"}); rec.Code == http.StatusOK {
		t.Fatal("a Redis account opened through the MySQL listener")
	}
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: rd.Token, User: rd.UserName, Protocol: "redis", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	rg := decode[gatewayapi.Grant](t, rec)
	if rg.AccountID != def || rg.Port != 6379 || rg.Username != "default" {
		t.Fatalf("redis grant: %+v", rg)
	}
	expect(t, gw.post("/connections/"+rg.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+rg.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: connect.SourceRedis, Command: "GET session:42", StartedAt: time.Now()},
	}}), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/connections/"+rg.ID.String()+"/commands", "")
	if b := rec.Body.String(); !strings.Contains(b, `"source":"redis"`) || !strings.Contains(b, "GET session:42") {
		t.Fatalf("redis commands: %s", b)
	}
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=redis", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"cache"`) || !strings.Contains(b, `"ssh_port":6379`) || strings.Contains(b, "maria") {
		t.Fatalf("redis targets: %s", b)
	}

	// MongoDB (ADR-0064): the same tokens, the gateway's MongoDB port, and
	// commands recorded with their own source.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"docs","address":"10.0.0.9","platform":"mongodb"}`)
	expect(t, rec, http.StatusCreated, "")
	docs := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+docs.String()+"/accounts", `{"username":"reporting","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	reporting := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, reporting, inventory.Secret{Password: "mongo password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"docs","effect":"allow","protocols":["mongodb"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+docs.String()+`"]}}`),
		http.StatusCreated, "")
	mg := issue(bobC, `{"account":"reporting","asset":"docs"}`)
	if mg.Protocol != "mongodb" || mg.Port != 27017 || mg.Gateway.Port != 17017 || mg.UserName != "bob#reporting@docs" {
		t.Fatalf("mongodb token: %+v", mg)
	}
	if rec := gw.post("/database", gatewayapi.DatabaseRequest{Token: mg.Token, User: mg.UserName, Protocol: "redis", ClientAddress: "192.0.2.20"}); rec.Code == http.StatusOK {
		t.Fatal("a MongoDB account opened through the Redis listener")
	}
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: mg.Token, User: mg.UserName, Protocol: "mongodb", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	mgr := decode[gatewayapi.Grant](t, rec)
	if mgr.AccountID != reporting || mgr.Port != 27017 || mgr.Username != "reporting" {
		t.Fatalf("mongodb grant: %+v", mgr)
	}
	expect(t, gw.post("/connections/"+mgr.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+mgr.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: connect.SourceMongoDB, Command: `find shop {"find": "orders"}`, StartedAt: time.Now()},
	}}), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/connections/"+mgr.ID.String()+"/commands", "")
	if b := rec.Body.String(); !strings.Contains(b, `"source":"mongodb"`) || !strings.Contains(b, `find shop`) {
		t.Fatalf("mongodb commands: %s", b)
	}
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=mongodb", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"docs"`) || !strings.Contains(b, `"ssh_port":27017`) || strings.Contains(b, "cache") {
		t.Fatalf("mongodb targets: %s", b)
	}

	// SQL Server (ADR-0065): the gateway's SQL Server port; statements
	// recorded as SQL.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"erp","address":"10.0.0.10","platform":"sqlserver"}`)
	expect(t, rec, http.StatusCreated, "")
	erp := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+erp.String()+"/accounts", `{"username":"finance","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	finance := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, finance, inventory.Secret{Password: "mssql password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"erp","effect":"allow","protocols":["sqlserver"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+erp.String()+`"]}}`),
		http.StatusCreated, "")
	ms := issue(bobC, `{"account":"finance","asset":"erp"}`)
	if ms.Protocol != "sqlserver" || ms.Port != 1433 || ms.Gateway.Port != 11433 || ms.UserName != "bob#finance@erp" {
		t.Fatalf("sqlserver token: %+v", ms)
	}
	if rec := gw.post("/database", gatewayapi.DatabaseRequest{Token: ms.Token, User: ms.UserName, Protocol: "mysql", ClientAddress: "192.0.2.20"}); rec.Code == http.StatusOK {
		t.Fatal("a SQL Server account opened through the MySQL listener")
	}
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: ms.Token, User: ms.UserName, Protocol: "sqlserver", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	msr := decode[gatewayapi.Grant](t, rec)
	if msr.AccountID != finance || msr.Port != 1433 || msr.Username != "finance" {
		t.Fatalf("sqlserver grant: %+v", msr)
	}
	// Its certificate (ADR-0105, PT2-03): trusted on first use, then
	// required; forgotten by an administrator.
	sqlCert := func(id uuid.UUID, fp string) *httptest.ResponseRecorder {
		return gw.post("/connections/"+id.String()+"/sqlserver-certificate", gatewayapi.RDPCertificateRequest{OrgID: acme.ID, Fingerprint: fp})
	}
	fpA := strings.TrimSuffix(strings.Repeat("ab:", 32), ":")
	fpB := strings.TrimSuffix(strings.Repeat("cd:", 32), ":")
	expect(t, sqlCert(msr.ID, "not a fingerprint"), http.StatusConflict, "CONNECTION_STATE")
	expect(t, sqlCert(msr.ID, fpA), http.StatusNoContent, "")
	expect(t, sqlCert(msr.ID, fpA), http.StatusNoContent, "")
	erpAsset := func() apigen.Asset {
		rec := alice.do(http.MethodGet, base+"/assets/"+erp.String(), "")
		expect(t, rec, http.StatusOK, "")
		return decode[apigen.Asset](t, rec)
	}
	if got := erpAsset().SqlserverCertificateFingerprint; got == nil || *got != "SHA256:"+fpA {
		t.Fatalf("trusted SQL Server certificate %v", got)
	}
	// A second connection with the same token meets another certificate.
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: ms.Token, User: ms.UserName, Protocol: "sqlserver", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	mitm := decode[gatewayapi.Grant](t, rec)
	expect(t, sqlCert(mitm.ID, fpB), http.StatusConflict, "CERTIFICATE_MISMATCH")
	var mitmStatus, mitmReason string
	if err := a.db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT status, reason FROM connections WHERE org_id = $1 AND id = $2", acme.ID, mitm.ID).Scan(&mitmStatus, &mitmReason)
	}); err != nil || mitmStatus != "failed" || mitmReason != "sqlserver_certificate_mismatch" {
		t.Fatalf("mismatch: %q %q %v", mitmStatus, mitmReason, err)
	}
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+erp.String(), `{"forget_sqlserver_certificate":true}`), http.StatusOK, "")
	if got := erpAsset().SqlserverCertificateFingerprint; got != nil {
		t.Fatalf("forgotten SQL Server certificate %v", *got)
	}
	// Not for another protocol's connection.
	expect(t, sqlCert(uuid.New(), fpA), http.StatusConflict, "CONNECTION_STATE")
	expect(t, gw.post("/connections/"+msr.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+msr.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: connect.SourceSQL, Command: "SELECT TOP 10 * FROM ledger", StartedAt: time.Now()},
	}}), http.StatusNoContent, "")
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=sqlserver", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"erp"`) || !strings.Contains(b, `"ssh_port":1433`) || strings.Contains(b, "docs") {
		t.Fatalf("sqlserver targets: %s", b)
	}

	// Oracle (ADR-0110): a token with the database's service name, a
	// route the client connects to, and a password short enough for
	// go-ora; the route gives the gateway the verifier of the token, which
	// is redeemed with its route only.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"ora","address":"10.0.0.12","platform":"oracle"}`)
	expect(t, rec, http.StatusCreated, "")
	ora := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+ora.String()+"/accounts", `{"username":"HR","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	hr := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, hr, inventory.Secret{Password: "a long password of the HR account, over 30 bytes"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ora","effect":"allow","protocols":["oracle"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+ora.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"HR","asset":"ora"}`), http.StatusBadRequest, "")
	expect(t, bobC.do(http.MethodPost, tokens, `{"account":"HR","asset":"ora","oracle_service":"FREE PDB"}`), http.StatusBadRequest, "")
	rec = bobC.do(http.MethodPost, tokens, `{"account":"HR","asset":"ora","oracle_service":"FREEPDB1"}`)
	expect(t, rec, http.StatusCreated, "")
	type oraToken struct {
		Token    string `json:"token"`
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
		UserName string `json:"user_name"`
		Gateway  struct {
			Port int `json:"port"`
		} `json:"gateway"`
		Oracle *struct {
			ServiceName     string `json:"service_name"`
			DatabaseService string `json:"database_service"`
		} `json:"oracle"`
	}
	ot := decode[oraToken](t, rec)
	if ot.Protocol != "oracle" || ot.Port != 1521 || ot.Gateway.Port != 12484 || ot.Oracle == nil ||
		ot.Oracle.DatabaseService != "FREEPDB1" || len(ot.Oracle.ServiceName) != len("bastion_")+42 || len(ot.Token) > 30 ||
		!strings.HasPrefix(ot.Token, connect.DatabaseTokenPrefix) {
		t.Fatalf("oracle token: %+v", ot)
	}
	rec = gw.post("/database/oracle-route", gatewayapi.OracleRouteRequest{Service: strings.ToUpper(ot.Oracle.ServiceName)})
	expect(t, rec, http.StatusOK, "")
	route := decode[gatewayapi.OracleRouteAnswer](t, rec)
	if route.User != "bob#HR@ora" || route.Address != "10.0.0.12" || route.Port != 1521 || route.Service != "FREEPDB1" || route.Username != "HR" ||
		len(route.Salt) != 32 || len(route.Key) != 64 {
		t.Fatalf("oracle route: %+v", route)
	}
	salt, _ := hex.DecodeString(route.Salt)
	if key, _ := o5logon.Key12C(ot.Token, salt, o5logon.Iterations); hex.EncodeToString(key) != route.Key {
		t.Fatal("the route's verifier is not the token's")
	}
	expect(t, gw.post("/database/oracle-route", gatewayapi.OracleRouteRequest{Service: "bastion_" + strings.Repeat("a", 42)}), http.StatusNotFound, "")
	expect(t, gw.post("/database/oracle-route", gatewayapi.OracleRouteRequest{Service: "FREEPDB1"}), http.StatusNotFound, "")
	oraOpen := func(route, secret string) *httptest.ResponseRecorder {
		return gw.post("/database", gatewayapi.DatabaseRequest{Token: secret, User: "anything", Protocol: "oracle", ClientAddress: "192.0.2.20", OracleRoute: route})
	}
	rec = oraOpen(ot.Oracle.ServiceName, ot.Token)
	expect(t, rec, http.StatusOK, "")
	if g := decode[gatewayapi.Grant](t, rec); g.AccountID != hr || g.Port != 1521 || g.Username != "HR" || g.Address != "10.0.0.12" {
		t.Fatalf("oracle grant: %+v", g)
	}
	// Not with another token's route, nor without a route, nor another
	// protocol's token.
	other := decode[oraToken](t, bobC.do(http.MethodPost, tokens, `{"account":"HR","asset":"ora","oracle_service":"FREEPDB1"}`))
	expect(t, oraOpen(other.Oracle.ServiceName, ot.Token), http.StatusUnauthorized, "")
	expect(t, gw.post("/database", gatewayapi.DatabaseRequest{Token: ot.Token, User: ot.UserName, Protocol: "oracle", ClientAddress: "192.0.2.20"}), http.StatusUnauthorized, "")
	expect(t, oraOpen(ot.Oracle.ServiceName, tk.Token), http.StatusUnauthorized, "")
	expect(t, gw.post("/database", gatewayapi.DatabaseRequest{Token: ot.Token, User: ot.UserName, Protocol: "postgresql", ClientAddress: "192.0.2.20", OracleRoute: ot.Oracle.ServiceName}), http.StatusUnauthorized, "")
	rec = bobC.do(http.MethodGet, tokens, "")
	if b := rec.Body.String(); !strings.Contains(b, `"service_name":"`+ot.Oracle.ServiceName+`"`) || strings.Contains(b, ot.Token) {
		t.Fatalf("oracle tokens listed: %s", b)
	}
	// A revoked token routes nowhere.
	var otID uuid.UUID
	for _, it := range decode[struct {
		Items []struct {
			ID     uuid.UUID `json:"id"`
			Oracle *struct {
				ServiceName string `json:"service_name"`
			} `json:"oracle"`
		} `json:"items"`
	}](t, rec).Items {
		if it.Oracle != nil && it.Oracle.ServiceName == ot.Oracle.ServiceName {
			otID = it.ID
		}
	}
	expect(t, bobC.do(http.MethodDelete, tokens+"/"+otID.String(), ""), http.StatusNoContent, "")
	expect(t, gw.post("/database/oracle-route", gatewayapi.OracleRouteRequest{Service: ot.Oracle.ServiceName}), http.StatusNotFound, "")
	expect(t, oraOpen(ot.Oracle.ServiceName, ot.Token), http.StatusUnauthorized, "")

	// Kubernetes (ADR-0072): a token account, the gateway's Kubernetes
	// port and its authority for the kubeconfig; requests recorded as
	// kubernetes commands.
	a.srv.DBPublicCA = "-----BEGIN CERTIFICATE-----\ngateway\n-----END CERTIFICATE-----\n"
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"k8s-prod","address":"10.0.0.11","platform":"kubernetes"}`)
	expect(t, rec, http.StatusCreated, "")
	k8s := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+k8s.String()+"/accounts", `{"username":"deployer","credential_type":"token"}`)
	expect(t, rec, http.StatusCreated, "")
	deployer := decodeID(t, rec.Body.String())
	if _, err := inv.SetSecret(ctx, v, acme.ID, deployer, inventory.Secret{Token: "sa-token"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"k8s","effect":"allow","protocols":["kubernetes"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+k8s.String()+`"]}}`),
		http.StatusCreated, "")
	kt := issue(bobC, `{"account":"deployer","asset":"k8s-prod"}`)
	if kt.Protocol != "kubernetes" || kt.Port != 6443 || kt.Gateway.Port != 16443 || kt.UserName != "bob#deployer@k8s-prod" ||
		kt.Gateway.CaCertificate == nil || *kt.Gateway.CaCertificate != a.srv.DBPublicCA {
		t.Fatalf("kubernetes token: %+v", kt)
	}
	if rec := gw.post("/database", gatewayapi.DatabaseRequest{Token: kt.Token, User: kt.UserName, Protocol: "postgresql", ClientAddress: "192.0.2.20"}); rec.Code == http.StatusOK {
		t.Fatal("a Kubernetes account opened through the PostgreSQL listener")
	}
	rec = gw.post("/database", gatewayapi.DatabaseRequest{Token: kt.Token, User: kt.UserName, Protocol: "kubernetes", ClientAddress: "192.0.2.20"})
	expect(t, rec, http.StatusOK, "")
	kr := decode[gatewayapi.Grant](t, rec)
	if kr.AccountID != deployer || kr.Port != 6443 || kr.CredentialType != "token" {
		t.Fatalf("kubernetes grant: %+v", kr)
	}
	expect(t, gw.post("/connections/"+kr.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+kr.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: connect.SourceKubernetes, Command: "get pods -n prod", StartedAt: time.Now()},
	}}), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/connections/"+kr.ID.String()+"/commands", "")
	if b := rec.Body.String(); !strings.Contains(b, `"source":"kubernetes"`) || !strings.Contains(b, "get pods -n prod") {
		t.Fatalf("kubernetes commands: %s", b)
	}
	// The database gateway reports the recordings of Kubernetes streams
	// (ADR-0084), and of no other protocol.
	ended := time.Now().UTC()
	stream := gatewayapi.RecordingRequest{OrgID: acme.ID, Channel: 1, Failed: true, KeyCiphertext: "vault:v1:a2V5",
		StartedAt: ended.Add(-time.Minute), EndedAt: ended}
	expect(t, gw.post("/connections/"+kr.ID.String()+"/recordings", stream), http.StatusNoContent, "")
	expect(t, gw.post("/connections/"+rg.ID.String()+"/recordings", stream), http.StatusConflict, "CONNECTION_STATE")
	rec = alice.do(http.MethodGet, base+"/connections/"+kr.ID.String()+"/recordings", "")
	if b := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(b, `"status":"failed"`) {
		t.Fatalf("kubernetes recordings: %d %s", rec.Code, b)
	}
	rec = bobC.do(http.MethodGet, base+"/my-targets?protocol=kubernetes", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"name":"k8s-prod"`) || !strings.Contains(b, `"ssh_port":6443`) || strings.Contains(b, "erp") {
		t.Fatalf("kubernetes targets: %s", b)
	}

	// A forged token: the second to last character, whose six bits are all
	// data, always changed (an "AA" suffix could leave the real token).
	forged := "A"
	if tk.Token[len(tk.Token)-2] == 'A' {
		forged = "B"
	}
	expect(t, open(tk.Token[:len(tk.Token)-2]+forged+tk.Token[len(tk.Token)-1:], tk.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, open(strings.TrimPrefix(tk.Token, connect.DatabaseTokenPrefix), tk.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")
	expect(t, open("bob's password", tk.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")

	// The database gateway reports its connection's life and statements.
	rec = open(tk.Token, tk.UserName)
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	id := g.ID.String()
	expect(t, gw.post("/connections/"+id+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	now := time.Now()
	expect(t, gw.post("/connections/"+id+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: connect.SourceSQL, Command: "SELECT count(*) FROM orders", StartedAt: now},
	}}), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/connections/"+id+"/commands", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"source":"sql"`) || !strings.Contains(rec.Body.String(), "SELECT count(*) FROM orders") {
		t.Fatalf("commands: %s", rec.Body)
	}
	// SFTP's transfers are the SSH gateway's: the database gateway reports
	// exports only (ADR-0093).
	expect(t, gw.post("/connections/"+id+"/transfers", gatewayapi.TransfersRequest{OrgID: acme.ID, Items: []gatewayapi.TransferItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: connect.OpDownload, Path: "/etc/passwd", Bytes: 10, Outcome: connect.OutcomeOK, StartedAt: now, EndedAt: now},
	}}), http.StatusBadRequest, "BAD_REQUEST")
	sum := strings.Repeat("ab", 32)
	export := gatewayapi.TransferItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Operation: connect.OpExport, Path: "shop.orders (csv)",
		Bytes: 1234, SHA256: sum, Outcome: connect.OutcomeOK, StartedAt: now, EndedAt: now}
	bad := export
	bad.ID, bad.SHA256 = uuid.Must(uuid.NewV7()), "ABC"
	expect(t, gw.post("/connections/"+id+"/transfers", gatewayapi.TransfersRequest{OrgID: acme.ID, Items: []gatewayapi.TransferItem{bad}}), http.StatusBadRequest, "BAD_REQUEST")
	expect(t, gw.post("/connections/"+id+"/transfers", gatewayapi.TransfersRequest{OrgID: acme.ID, Items: []gatewayapi.TransferItem{export}}), http.StatusNoContent, "")
	rec = alice.do(http.MethodGet, base+"/connections/"+id+"/transfers", "")
	expect(t, rec, http.StatusOK, "")
	if b := rec.Body.String(); !strings.Contains(b, `"operation":"export"`) || !strings.Contains(b, `"sha256":"`+sum+`"`) || !strings.Contains(b, `"bytes":1234`) {
		t.Fatalf("export: %s", b)
	}
	// Another gateway cannot end it.
	peer = "spiffe://bastionos/gateway/db/gw-1"
	if rec := gw.post("/connections/"+id+"/end", gatewayapi.StateRequest{OrgID: acme.ID}); rec.Code == http.StatusNoContent {
		t.Fatalf("end by another gateway: %d", rec.Code)
	}
	peer = dbGateway
	expect(t, gw.post("/connections/"+id+"/end", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// The token outlives the console session that issued it.
	expect(t, bobC.do(http.MethodPost, "/api/v1/auth/logout", ""), http.StatusNoContent, "")
	expect(t, open(tk.Token, tk.UserName), http.StatusOK, "")

	// Listed for its owner only, without the secret; revoked, it opens nothing.
	bob2 := a.login("bob")
	rec = bob2.do(http.MethodGet, tokens, "")
	expect(t, rec, http.StatusOK, "")
	var list []token
	for _, it := range decode[struct{ Items []token }](t, rec).Items {
		if it.Protocol != "oracle" { // seen above
			list = append(list, it)
		}
	}
	if len(list) != 6 || list[5].ID != tk.ID || list[5].Token != "" || list[5].LastUsedAt == nil || list[5].UserName != tk.UserName ||
		list[4].ID != my.ID || list[4].Gateway.Port != 13306 || list[3].ID != rd.ID || list[3].Gateway.Port != 16379 ||
		list[2].ID != mg.ID || list[2].Gateway.Port != 17017 || list[1].ID != ms.ID || list[1].Gateway.Port != 11433 ||
		list[0].ID != kt.ID || list[0].Gateway.Port != 16443 {
		t.Fatalf("list: %s", rec.Body)
	}
	rec = alice.do(http.MethodGet, tokens, "")
	if len(decode[struct{ Items []token }](t, rec).Items) != 0 {
		t.Fatalf("alice sees bob's tokens: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodDelete, tokens+"/"+tk.ID.String(), ""), http.StatusNotFound, "")
	expect(t, bob2.do(http.MethodDelete, tokens+"/"+tk.ID.String(), ""), http.StatusNoContent, "")
	expect(t, bob2.do(http.MethodDelete, tokens+"/"+tk.ID.String(), ""), http.StatusNotFound, "")
	expect(t, open(tk.Token, tk.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")

	// An expired token opens nothing.
	conns.SetNow(func() time.Time { return time.Now().Add(-2 * time.Hour) })
	old := issue(bob2, `{"account":"app_ro","asset":"pg-prod","ttl_minutes":60}`)
	conns.SetNow(time.Now)
	expect(t, open(old.Token, old.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")

	// A token opens a session only while connect is granted: carol's
	// policy loses it after her token was issued.
	expect(t, alice.do(http.MethodPut, filesPolicy, files(`"download","connect"`)), http.StatusOK, "")
	carols := issue(carol, `{"account":"app_ro","asset":"pg-prod"}`)
	expect(t, alice.do(http.MethodPut, filesPolicy, files(`"download"`)), http.StatusOK, "")
	expect(t, open(carols.Token, carols.UserName), http.StatusForbidden, "ACCESS_DENIED")

	// The policy no longer allows it: refused at connection, audited.
	fresh := issue(bob2, `{"account":"app_ro","asset":"pg-prod"}`)
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"no db","effect":"deny","subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+pg.String()+`"]}}`),
		http.StatusCreated, "")
	expect(t, open(fresh.Token, fresh.UserName), http.StatusForbidden, "ACCESS_DENIED")

	// An account that never served can still be deleted with its tokens.
	rec = alice.do(http.MethodPost, base+"/assets", `{"name":"pg-tmp","address":"10.0.0.9","platform":"postgresql"}`)
	expect(t, rec, http.StatusCreated, "")
	tmp := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+tmp.String()+"/accounts", `{"username":"scratch","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	scratch := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"tmp","effect":"allow","protocols":["postgresql"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+tmp.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	tmpPolicy := base + "/access-policies/" + decodeID(t, rec.Body.String()).String()
	scratchToken := issue(bob2, `{"account":"scratch","asset":"pg-tmp"}`)
	expect(t, alice.do(http.MethodDelete, tmpPolicy, ""), http.StatusNoContent, "")
	expect(t, alice.do(http.MethodDelete, base+"/accounts/"+scratch.String(), ""), http.StatusNoContent, "")
	expect(t, open(scratchToken.Token, scratchToken.UserName), http.StatusUnauthorized, "UNAUTHENTICATED")

	// A disabled user's tokens open nothing.
	disabled := "disabled"
	if _, err := a.iam.UpdateUser(ctx, bob.ID, iam.UserUpdate{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if rec := open(fresh.Token, fresh.UserName); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user: %d", rec.Code)
	}

	// Issued and revoked tokens are audited, decisions too.
	var issued, revoked, decisions int
	for _, it := range a.auditEvents(alice, acme.ID).Items {
		switch it.Envelope.Schema {
		case connect.DatabaseTokenIssued:
			issued++
			raw, _ := json.Marshal(it.Envelope)
			if strings.Contains(string(raw), connect.DatabaseTokenPrefix) {
				t.Fatalf("token in the audit: %s", raw)
			}
		case connect.DatabaseTokenRevoked:
			revoked++
		case connect.AccessDecision:
			if it.Envelope.Target["protocol"] == "postgresql" {
				decisions++
			}
		}
	}
	if issued != 12 || revoked != 2 || decisions < 6 { // two Oracle tokens, one revoked
		t.Errorf("audit: issued %d, revoked %d, decisions %d", issued, revoked, decisions)
	}
}
