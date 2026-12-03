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
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestCommandReviews covers commands held for a review (ADR-0076): the
// policy's review settings, the gateway's request and wait, who may see
// and decide a review, and the records of the commands it held.
func TestCommandReviews(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	carol := a.user(acme.ID, "carol", "")
	dave := a.user(acme.ID, "dave", "")
	a.user(acme.ID, "frank", "")
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	alice, bobS, carolS, daveS, frankS, eve := a.login("alice"), a.login("bob"), a.login("carol"), a.login("dave"), a.login("frank"), a.login("eve")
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
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	rec = alice.do(http.MethodPost, base+"/groups", `{"name":"ops"}`)
	expect(t, rec, http.StatusCreated, "")
	ops := decodeID(t, rec.Body.String())
	expect(t, alice.do(http.MethodPut, base+"/groups/"+ops.String()+"/members/"+dave.ID.String(), ""), http.StatusNoContent, "")

	// A review policy: SSH only, with reviewers; no other action names any.
	policies := base + "/command-policies"
	for _, bad := range []string{
		`{"name":"r","priority":10,"action":"review","match":"contains","patterns":["restart"]}`,
		`{"name":"r","priority":10,"action":"review","match":"contains","patterns":["restart"],"protocols":["postgresql"],"review":{"users":["` + carol.ID.String() + `"]}}`,
		`{"name":"r","priority":10,"action":"deny","match":"contains","patterns":["restart"],"review":{"users":["` + carol.ID.String() + `"]}}`,
		`{"name":"r","priority":10,"action":"review","match":"contains","patterns":["restart"],"review":{"users":["` + uuid.NewString() + `"]}}`,
		`{"name":"r","priority":10,"action":"review","match":"contains","patterns":["restart"],"review":{"users":["` + carol.ID.String() + `"],"minutes":31}}`,
	} {
		if rec := alice.do(http.MethodPost, policies, bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d %s", bad, rec.Code, rec.Body)
		}
	}
	rec = alice.do(http.MethodPost, policies, `{"name":"restarts","priority":10,"action":"review","match":"contains","patterns":["systemctl restart"],`+
		`"review":{"users":["`+carol.ID.String()+`","`+bob.ID.String()+`"],"groups":["`+ops.String()+`"]}}`)
	expect(t, rec, http.StatusCreated, "")
	var pol struct {
		ID        uuid.UUID `json:"id"`
		Protocols []string  `json:"protocols"`
		Review    struct {
			Users   []uuid.UUID `json:"users"`
			Groups  []uuid.UUID `json:"groups"`
			Minutes int         `json:"minutes"`
		} `json:"review"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if strings.Join(pol.Protocols, ",") != "ssh" || len(pol.Review.Users) != 2 || len(pol.Review.Groups) != 1 || pol.Review.Minutes != 5 {
		t.Fatalf("policy: %s", rec.Body)
	}
	rec = alice.do(http.MethodPost, policies, `{"name":"rm","priority":20,"action":"deny","match":"contains","patterns":["rm -rf"]}`)
	expect(t, rec, http.StatusCreated, "")
	denyPolicy := decodeID(t, rec.Body.String())

	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	peer := sshGateway
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	token := decode[gatewayapi.SessionResponse](t, rec).Session
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh", EnforcesActions: true,
		ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	id := decode[gatewayapi.Grant](t, rec).ID
	conn := "/connections/" + id.String()
	ref := gatewayapi.CommandPolicyRef{ID: pol.ID, Name: "restarts", Version: 1, Action: "review"}
	ask := gatewayapi.ReviewRequest{OrgID: acme.ID, Channel: 1, Source: "exec", Command: "systemctl restart nginx", Policy: ref}

	// Only once the connection relays.
	expect(t, gw.post(conn+"/command-reviews", ask), http.StatusConflict, "CONNECTION_STATE")
	expect(t, gw.post(conn+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	// A policy that does not hold commands cannot be asked for.
	other := ask
	other.Policy = gatewayapi.CommandPolicyRef{ID: denyPolicy, Name: "rm", Version: 1, Action: "review"}
	expect(t, gw.post(conn+"/command-reviews", other), http.StatusConflict, "UNAVAILABLE")
	other.Policy.ID = uuid.New()
	expect(t, gw.post(conn+"/command-reviews", other), http.StatusConflict, "UNAVAILABLE")
	// Nor one changed since the gateway read it.
	other = ask
	other.Policy.Version = 2
	expect(t, gw.post(conn+"/command-reviews", other), http.StatusConflict, "UNAVAILABLE")
	other = ask
	other.Source = "sql"
	expect(t, gw.post(conn+"/command-reviews", other), http.StatusBadRequest, "")
	// Only the gateway that holds the connection asks.
	peer = "spiffe://bastionos/gateway/ssh/gw-1"
	expect(t, gw.post(conn+"/command-reviews", ask), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway

	held := func() gatewayapi.ReviewResponse {
		t.Helper()
		rec := gw.post(conn+"/command-reviews", ask)
		expect(t, rec, http.StatusOK, "")
		r := decode[gatewayapi.ReviewResponse](t, rec)
		if r.Status != "pending" || time.Until(r.ExpiresAt) < 4*time.Minute {
			t.Fatalf("review: %+v", r)
		}
		return r
	}
	first := held()
	wait := func(r uuid.UUID, seconds int) gatewayapi.ReviewResponse {
		t.Helper()
		rec := gw.post(conn+"/command-reviews/"+r.String()+"/wait", gatewayapi.ReviewWaitRequest{OrgID: acme.ID, WaitSeconds: seconds})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.ReviewResponse](t, rec)
	}
	start := time.Now()
	if r := wait(first.ID, 1); r.Status != "pending" || time.Since(start) < time.Second {
		t.Fatalf("wait: %+v after %v", r, time.Since(start))
	}
	expect(t, gw.post(conn+"/command-reviews/"+first.ID.String()+"/wait", gatewayapi.ReviewWaitRequest{OrgID: acme.ID, WaitSeconds: 21}),
		http.StatusBadRequest, "")

	// Who sees it.
	type review struct {
		ID        uuid.UUID `json:"id"`
		Status    string    `json:"status"`
		MayDecide bool      `json:"may_decide"`
		Comment   string    `json:"comment"`
		DecidedBy string    `json:"decided_by_username"`
	}
	list := func(s *session, query string) []review {
		t.Helper()
		rec := s.do(http.MethodGet, base+"/command-reviews"+query, "")
		expect(t, rec, http.StatusOK, "")
		return decode[struct {
			Items []review `json:"items"`
		}](t, rec).Items
	}
	if l := list(carolS, ""); len(l) != 1 || l[0].ID != first.ID || !l[0].MayDecide {
		t.Fatalf("carol to review: %+v", l)
	}
	if l := list(daveS, "?view=to_review"); len(l) != 1 || !l[0].MayDecide { // through ops
		t.Fatalf("dave to review: %+v", l)
	}
	if l := list(frankS, ""); len(l) != 0 {
		t.Fatalf("frank to review: %+v", l)
	}
	// The user who typed it reviews nothing of theirs, but sees it.
	if l := list(bobS, ""); len(l) != 0 {
		t.Fatalf("bob to review: %+v", l)
	}
	if l := list(bobS, "?view=mine"); len(l) != 1 || l[0].MayDecide {
		t.Fatalf("bob's own: %+v", l)
	}
	expect(t, bobS.do(http.MethodGet, base+"/command-reviews?view=all", ""), http.StatusForbidden, "")
	expect(t, bobS.do(http.MethodGet, base+"/command-reviews?view=other", ""), http.StatusBadRequest, "")
	if l := list(eve, "?view=all&status=pending"); len(l) != 1 {
		t.Fatalf("eve, all pending: %+v", l)
	}
	one := base + "/command-reviews/" + first.ID.String()
	expect(t, bobS.do(http.MethodGet, one, ""), http.StatusOK, "")
	expect(t, eve.do(http.MethodGet, one, ""), http.StatusOK, "")
	expect(t, frankS.do(http.MethodGet, one, ""), http.StatusNotFound, "")

	// Who decides it: a reviewer, never its own user; a denial says why.
	expect(t, bobS.do(http.MethodPost, one+"/approve", `{}`), http.StatusForbidden, "")
	expect(t, eve.do(http.MethodPost, one+"/approve", `{}`), http.StatusForbidden, "")
	expect(t, frankS.do(http.MethodPost, one+"/approve", `{}`), http.StatusNotFound, "")
	expect(t, carolS.do(http.MethodPost, one+"/deny", `{"comment":"  "}`), http.StatusBadRequest, "")
	rec = carolS.do(http.MethodPost, one+"/approve", `{"comment":"change CHG-12"}`)
	expect(t, rec, http.StatusOK, "")
	if r := decode[review](t, rec); r.Status != "approved" || r.MayDecide || r.DecidedBy != "carol" {
		t.Fatalf("approved: %s", rec.Body)
	}
	expect(t, daveS.do(http.MethodPost, one+"/deny", `{"comment":"no"}`), http.StatusConflict, "REVIEW_DECIDED")
	if r := wait(first.ID, 5); r.Status != "approved" || r.Reviewer != "carol" || r.Comment != "change CHG-12" {
		t.Fatalf("approved wait: %+v", r)
	}

	// The command ran: its record names the review.
	report := func(items ...gatewayapi.CommandItem) *httptest.ResponseRecorder {
		return gw.post(conn+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: items})
	}
	started := time.Now().UTC()
	ended := started.Add(time.Second)
	zero := 0
	ran := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "exec", Command: "systemctl restart nginx",
		StartedAt: started, ExitStatus: &zero, EndedAt: &ended, Policy: &ref, ReviewID: &first.ID}
	wrongChannel := ran
	wrongChannel.Channel = 2
	expect(t, report(wrongChannel), http.StatusBadRequest, "")
	noReview := ran
	noReview.ReviewID = nil // a review policy's command without a review never ran
	expect(t, report(noReview), http.StatusBadRequest, "")
	expect(t, report(ran), http.StatusNoContent, "")

	// The gateway stopped waiting for the second: it ends, and no later
	// approval can let it run.
	second := held()
	refused := gatewayapi.CommandItem{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "exec", Command: "systemctl restart nginx",
		StartedAt: started, Policy: &ref, ReviewID: &second.ID}
	withExit := refused
	withExit.ExitStatus, withExit.EndedAt = &zero, &ended
	expect(t, report(withExit), http.StatusBadRequest, "")
	expect(t, report(refused), http.StatusNoContent, "")
	expect(t, carolS.do(http.MethodPost, base+"/command-reviews/"+second.ID.String()+"/approve", `{}`), http.StatusConflict, "REVIEW_DECIDED")
	if r := wait(second.ID, 1); r.Status != "expired" {
		t.Fatalf("abandoned: %+v", r)
	}
	// A third is denied.
	third := held()
	expect(t, daveS.do(http.MethodPost, base+"/command-reviews/"+third.ID.String()+"/deny", `{"comment":"not during the freeze"}`), http.StatusOK, "")
	if r := wait(third.ID, 1); r.Status != "denied" || r.Reviewer != "dave" || r.Comment != "not during the freeze" {
		t.Fatalf("denied: %+v", r)
	}

	// The history: what ran, and what was refused.
	history := func(decision string) []string {
		t.Helper()
		rec := eve.do(http.MethodGet, base+"/commands?decision="+decision, "")
		expect(t, rec, http.StatusOK, "")
		var out []string
		for _, it := range decode[struct {
			Items []struct {
				ID           uuid.UUID `json:"id"`
				ReviewStatus string    `json:"review_status"`
			} `json:"items"`
		}](t, rec).Items {
			out = append(out, it.ReviewStatus)
		}
		return out
	}
	if h := history("accepted"); strings.Join(h, ",") != "approved" {
		t.Fatalf("accepted: %v", h)
	}
	if h := history("denied"); strings.Join(h, ",") != "expired" {
		t.Fatalf("denied: %v", h)
	}
	if l := list(eve, "?view=all"); len(l) != 3 || l[0].ID != third.ID || l[0].Status != "denied" || l[1].Status != "expired" || l[2].Status != "approved" {
		t.Fatalf("all reviews: %+v", l)
	}

	// Each step is audited, the decisions as their reviewer.
	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, r := range recs {
		var env struct {
			Schema string              `json:"schema"`
			Actor  struct{ ID string } `json:"actor"`
			Data   map[string]any      `json:"data"`
		}
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema != connect.CommandReviewEvent {
			continue
		}
		who := "bob"
		switch env.Actor.ID {
		case carol.ID.String():
			who = "carol"
		case dave.ID.String():
			who = "dave"
		}
		steps = append(steps, who+":"+env.Data["status"].(string))
	}
	if got := strings.Join(steps, ","); got != "dave:denied,bob:pending,bob:expired,bob:pending,carol:approved,bob:pending" {
		t.Fatalf("audited: %s", got)
	}
	if _, err := audit.Verify(ctx, a.db, acme.ID); err != nil {
		t.Fatal(err)
	}

	// An invitee who typed in the line is named, and may not approve it
	// even when they are a reviewer.
	typed := ask
	typed.Source, typed.TypedBy = "terminal", []uuid.UUID{carol.ID}
	expect(t, gw.post(conn+"/command-reviews", typed), http.StatusBadRequest, "") // not invited
	expect(t, bobS.do(http.MethodPost, base+"/connections/"+id.String()+"/shares", `{"username":"carol"}`), http.StatusCreated, "")
	execTyped := typed
	execTyped.Source = "exec"
	expect(t, gw.post(conn+"/command-reviews", execTyped), http.StatusBadRequest, "")
	rec = gw.post(conn+"/command-reviews", typed)
	expect(t, rec, http.StatusOK, "")
	fourth := decode[gatewayapi.ReviewResponse](t, rec).ID
	four := base + "/command-reviews/" + fourth.String()
	rec = carolS.do(http.MethodGet, four, "")
	expect(t, rec, http.StatusOK, "")
	if decode[review](t, rec).MayDecide {
		t.Fatalf("carol typed it: %s", rec.Body)
	}
	expect(t, carolS.do(http.MethodPost, four+"/approve", `{}`), http.StatusForbidden, "")
	expect(t, daveS.do(http.MethodPost, four+"/approve", `{}`), http.StatusOK, "")

	// A review nobody follows any more is recorded expired by the sweep,
	// once.
	held()
	conns.SetNow(func() time.Time { return time.Now().Add(10 * time.Minute) })
	if n, err := conns.ExpireReviews(ctx); err != nil || n != 1 {
		t.Fatalf("expired: %d %v", n, err)
	}
	if n, err := conns.ExpireReviews(ctx); err != nil || n != 0 {
		t.Fatalf("expired again: %d %v", n, err)
	}
	conns.SetNow(time.Now)
}
