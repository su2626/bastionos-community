// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestConnectionReviews covers a reviewer's confirmation at each
// connection (ADR-0138): the policy's settings, the console's ticket held
// until a reviewer approves, one approval for one connection, the SSH
// gateway's direct sign-in and its wait, and who may decide.
func TestConnectionReviews(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	a.user(acme.ID, "frank", "")
	alice, bobS, carolS, frankS := a.login("alice"), a.login("bob"), a.login("carol"), a.login("frank")
	base := "/api/v1/orgs/" + acme.ID.String()

	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"unix","protocols":[{"name":"ssh","port":22},{"name":"telnet","port":23}]}`)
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
	subjects := `"subjects":{"users":["` + bob.ID.String() + `"]},"targets":{"assets":["` + web01.String() + `"]}`
	// Reviewers on an allow only, members, at most 30 minutes.
	for _, bad := range []string{
		`{"name":"p","effect":"deny",` + subjects + `,"confirmation":{"users":["` + carol.ID.String() + `"]}}`,
		`{"name":"p","effect":"allow",` + subjects + `,"confirmation":{"users":["` + uuid.NewString() + `"]}}`,
		`{"name":"p","effect":"allow",` + subjects + `,"confirmation":{"users":["` + carol.ID.String() + `"],"minutes":31}}`,
		`{"name":"p","effect":"allow",` + subjects + `,"confirmation":{"minutes":5}}`,
	} {
		if rec := alice.do(http.MethodPost, base+"/access-policies", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s", bad, rec.Code, rec.Body)
		}
	}
	rec = alice.do(http.MethodPost, base+"/access-policies", `{"name":"shell","effect":"allow","protocols":["ssh","telnet"],"actions":["connect"],`+
		subjects+`,"confirmation":{"users":["`+carol.ID.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	var pol struct {
		Confirmation struct {
			Users   []uuid.UUID `json:"users"`
			Minutes int         `json:"minutes"`
		} `json:"confirmation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if len(pol.Confirmation.Users) != 1 || pol.Confirmation.Minutes != 5 {
		t.Fatalf("policy: %s", rec.Body)
	}

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Authz: a.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	type problem struct {
		Code     string    `json:"code"`
		ReviewID uuid.UUID `json:"review_id"`
	}
	type review struct {
		ID        uuid.UUID `json:"id"`
		Status    string    `json:"status"`
		MayDecide bool      `json:"may_decide"`
		UsedAt    *string   `json:"used_at"`
	}
	ticket := func() *http.Response {
		t.Helper()
		return bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`).Result()
	}

	// The console's ticket waits for carol.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusConflict, "CONFIRMATION_REQUIRED")
	first := decode[problem](t, rec).ReviewID
	// Asking again follows the same one.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusConflict, "CONFIRMATION_REQUIRED")
	if again := decode[problem](t, rec).ReviewID; again != first {
		t.Fatalf("second ask: %v, want %v", again, first)
	}
	one := base + "/connection-reviews/" + first.String()
	if r := decode[review](t, bobS.do(http.MethodGet, one, "")); r.Status != "pending" || r.MayDecide {
		t.Fatalf("bob's view: %+v", r)
	}
	if l := decode[struct {
		Items []review `json:"items"`
	}](t, carolS.do(http.MethodGet, base+"/connection-reviews", "")).Items; len(l) != 1 || !l[0].MayDecide {
		t.Fatalf("carol to review: %+v", l)
	}
	expect(t, frankS.do(http.MethodGet, one, ""), http.StatusNotFound, "")
	// Nobody confirms their own; frank is no reviewer; a refusal needs a
	// comment.
	expect(t, bobS.do(http.MethodPost, one+"/approve", `{}`), http.StatusForbidden, "")
	expect(t, frankS.do(http.MethodPost, one+"/approve", `{}`), http.StatusNotFound, "")
	expect(t, carolS.do(http.MethodPost, one+"/deny", `{"comment":" "}`), http.StatusBadRequest, "")
	expect(t, carolS.do(http.MethodPost, one+"/approve", `{}`), http.StatusOK, "")
	expect(t, carolS.do(http.MethodPost, one+"/deny", `{"comment":"no"}`), http.StatusConflict, "REVIEW_DECIDED")
	// An approval for SSH opens no Telnet connection.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01","mode":"telnet"}`)
	expect(t, rec, http.StatusConflict, "CONFIRMATION_REQUIRED")
	if other := decode[problem](t, rec).ReviewID; other == first {
		t.Fatal("telnet used the ssh approval")
	}

	// The approval opens one ticket, which the gateway redeems without
	// asking again.
	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	if r := decode[review](t, bobS.do(http.MethodGet, one, "")); r.Status != "approved" || r.UsedAt == nil {
		t.Fatalf("used: %+v", r)
	}
	if res := ticket(); res.StatusCode != http.StatusConflict {
		t.Fatalf("a second ticket: %d", res.StatusCode)
	}

	// Through the SSH gateway: a gateway that cannot hold the user is
	// refused; one that can follows the confirmation.
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	ask := gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh", EnforcesActions: true,
		ClientAddress: "192.0.2.10"}
	expect(t, gw.post("/connections", ask), http.StatusForbidden, "ACCESS_DENIED")
	ask.CanConfirm = true
	rec = gw.post("/connections", ask)
	expect(t, rec, http.StatusConflict, "CONFIRMATION_REQUIRED")
	held := decode[gatewayapi.Error](t, rec)
	if held.ReviewID == nil || held.OrgID == nil || *held.OrgID != acme.ID {
		t.Fatalf("held: %+v", held)
	}
	wait := gatewayapi.ConfirmationWaitRequest{Session: token, OrgID: acme.ID, ReviewID: *held.ReviewID, WaitSeconds: 1}
	start := time.Now()
	rec = gw.post("/connection-confirmation/wait", wait)
	expect(t, rec, http.StatusOK, "")
	if r := decode[gatewayapi.ConfirmationWaitResponse](t, rec); r.Status != "pending" || time.Since(start) < time.Second {
		t.Fatalf("wait: %+v", r)
	}
	// Another session does not follow it.
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "carol", Password: "password of carol", ClientAddress: "192.0.2.11"})
	expect(t, rec, http.StatusOK, "")
	other := wait
	other.Session = decode[gatewayapi.SessionResponse](t, rec).Session
	expect(t, gw.post("/connection-confirmation/wait", other), http.StatusNotFound, "")
	expect(t, carolS.do(http.MethodPost, base+"/connection-reviews/"+held.ReviewID.String()+"/deny", `{"comment":"not now"}`), http.StatusOK, "")
	rec = gw.post("/connection-confirmation/wait", wait)
	expect(t, rec, http.StatusOK, "")
	if r := decode[gatewayapi.ConfirmationWaitResponse](t, rec); r.Status != "denied" || r.Reviewer != "carol" || r.Comment != "not now" {
		t.Fatalf("denied: %+v", r)
	}
	// Refused, it asks anew; approved, the gateway connects.
	rec = gw.post("/connections", ask)
	expect(t, rec, http.StatusConflict, "CONFIRMATION_REQUIRED")
	next := decode[gatewayapi.Error](t, rec).ReviewID
	expect(t, carolS.do(http.MethodPost, base+"/connection-reviews/"+next.String()+"/approve", `{}`), http.StatusOK, "")
	expect(t, gw.post("/connections", ask), http.StatusOK, "")

	// Expiry: the pending ones past their end (this one and the Telnet
	// one) are recorded expired.
	expect(t, bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`), http.StatusConflict, "CONFIRMATION_REQUIRED")
	conns.SetNow(func() time.Time { return time.Now().Add(6 * time.Minute) })
	n, err := conns.ExpireConnReviews(ctx)
	if err != nil || n != 2 {
		t.Fatalf("expired %d, %v", n, err)
	}
	conns.SetNow(time.Now)

	// Without reviewers, nothing waits.
	rec = alice.do(http.MethodGet, base+"/access-policies", "")
	expect(t, rec, http.StatusOK, "")
	id := decode[struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}](t, rec).Items[0].ID
	expect(t, alice.do(http.MethodPut, base+"/access-policies/"+id.String(), `{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],`+
		subjects+`}`), http.StatusOK, "")
	expect(t, bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`), http.StatusCreated, "")
}
