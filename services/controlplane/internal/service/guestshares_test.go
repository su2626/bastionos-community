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

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// TestGuestShares covers guest links (ADR-0123): only the connection's
// user creates one; the first browser claims it, any other is refused;
// the guest waits until admitted; joins through the gateway; types only
// when granted and allowed by the organization; is cut off by a
// revocation or by the organization's setting; and everything is audited.
func TestGuestShares(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	bob := a.user(acme.ID, "bob", "")
	a.user(acme.ID, "carol", "")
	aliceS, bobS, carolS := a.login("alice"), a.login("bob"), a.login("carol")

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := aliceS.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = aliceS.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	root := decodeID(t, rec.Body.String())
	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	if _, err := inv.SetSecret(ctx, v, acme.ID, root, inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, aliceS.do(http.MethodPost, base+"/access-policies",
		`{"name":"shell","effect":"allow","protocols":["ssh"],"actions":["connect"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	conns := connect.New(a.db, inv)
	conns.Vault = v
	a.srv.Connections = conns
	mux := http.NewServeMux()
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Authz: a.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peer: func(*http.Request) string { return sshGateway }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}

	rec = bobS.do(http.MethodPost, base+"/terminal-tickets", `{"account":"root","asset":"web-01"}`)
	expect(t, rec, http.StatusCreated, "")
	rec = gw.post("/terminal", gatewayapi.TerminalRequest{Ticket: decode[struct {
		Ticket string `json:"ticket"`
	}](t, rec).Ticket, EnforcesActions: true, Modes: true, Exec: true})
	expect(t, rec, http.StatusOK, "")
	g := decode[gatewayapi.Grant](t, rec)
	expect(t, gw.post("/connections/"+g.ID.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// Only the owner creates a guest link, with a name and bounds.
	guests := base + "/connections/" + g.ID.String() + "/guest-shares"
	expect(t, carolS.do(http.MethodPost, guests, `{"name":"Jean"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"  "}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"Jean","expires_in_minutes":121}`), http.StatusBadRequest, "")
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"Jean","expires_in_minutes":4}`), http.StatusBadRequest, "")
	rec = bobS.do(http.MethodPost, guests, `{"name":"Jean, Acme support"}`)
	expect(t, rec, http.StatusCreated, "")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control: %q", rec.Header().Get("Cache-Control"))
	}
	created := decode[struct {
		Share struct {
			ID       uuid.UUID `json:"id"`
			UserID   uuid.UUID `json:"user_id"`
			Username string    `json:"username"`
			Mode     string    `json:"mode"`
			Guest    bool      `json:"guest"`
			Expires  time.Time `json:"expires_at"`
		} `json:"share"`
		Token string `json:"token"`
	}](t, rec)
	sh := created.Share
	if !sh.Guest || sh.UserID != sh.ID || sh.Username != "Jean, Acme support" || sh.Mode != "observe" ||
		time.Until(sh.Expires) > 31*time.Minute || created.Token == "" {
		t.Fatalf("guest share: %+v", created)
	}
	// The token is not listed again.
	if rec := bobS.do(http.MethodGet, base+"/connections/"+g.ID.String()+"/shares", ""); strings.Contains(rec.Body.String(), created.Token) {
		t.Fatalf("token listed: %s", rec.Body.String())
	}

	anon := func(path, body string) *httptest.ResponseRecorder {
		return a.do(nil, http.MethodPost, "/api/v1"+path, body, nil)
	}
	tok := `"token":"` + created.Token + `"`
	expect(t, anon("/guest/claim", `{"token":"nope"}`), http.StatusNotFound, "")
	expect(t, anon("/guest/state", `{`+tok+`}`), http.StatusNotFound, "") // not claimed yet

	// The first browser claims the link; a second is refused.
	rec = anon("/guest/claim", `{`+tok+`}`)
	expect(t, rec, http.StatusOK, "")
	cl := decode[struct {
		Claim string `json:"claim"`
		State struct {
			Status, Mode, OwnerUsername, GuestName string
		} `json:"state"`
	}](t, rec)
	if cl.Claim == "" || !strings.Contains(rec.Body.String(), `"status":"waiting"`) || !strings.Contains(rec.Body.String(), `"owner_username":"bob"`) {
		t.Fatalf("claim: %s", rec.Body.String())
	}
	claim := `,"claim":"` + cl.Claim + `"`
	expect(t, anon("/guest/claim", `{`+tok+`}`), http.StatusConflict, "GUEST_LINK_USED")
	expect(t, anon("/guest/claim", `{`+tok+`,"claim":"AAAA"}`), http.StatusConflict, "GUEST_LINK_USED")
	rec = anon("/guest/claim", `{`+tok+claim+`}`)
	expect(t, rec, http.StatusOK, "")
	if strings.Contains(rec.Body.String(), `"claim"`) {
		t.Fatalf("claim given twice: %s", rec.Body.String())
	}

	// Waiting: no ticket until the owner admits the guest.
	expect(t, anon("/guest/tickets", `{`+tok+claim+`}`), http.StatusConflict, "GUEST_NOT_ADMITTED")
	admit := base + "/shares/" + sh.ID.String() + "/admit"
	expect(t, carolS.do(http.MethodPost, admit, ""), http.StatusNotFound, "")
	rec = bobS.do(http.MethodPost, admit, "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"guest_admitted_at"`) || !strings.Contains(rec.Body.String(), `"guest_address"`) {
		t.Fatalf("admitted: %s", rec.Body.String())
	}
	expect(t, bobS.do(http.MethodPost, admit, ""), http.StatusOK, "")
	rec = anon("/guest/state", `{`+tok+claim+`}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"status":"admitted"`) || !strings.Contains(rec.Body.String(), `"mode":"observe"`) {
		t.Fatalf("state: %s", rec.Body.String())
	}

	// The guest joins through the gateway, as a member invitee would.
	ticket := func() string {
		t.Helper()
		rec := anon("/guest/tickets", `{`+tok+claim+`}`)
		expect(t, rec, http.StatusCreated, "")
		return decode[struct {
			Ticket string `json:"ticket"`
		}](t, rec).Ticket
	}
	rec = gw.post("/shares", gatewayapi.ShareRequest{Ticket: ticket()})
	expect(t, rec, http.StatusOK, "")
	j := decode[gatewayapi.ShareJoin](t, rec)
	if j.ConnectionID != g.ID || j.Mode != "observe" || j.UserID != sh.ID || j.Username != "Jean, Acme support (guest)" {
		t.Fatalf("join: %+v", j)
	}
	beat := func() gatewayapi.ShareHeartbeatResponse {
		t.Helper()
		rec := gw.post("/shares/"+j.ID.String()+"/heartbeat", gatewayapi.StateRequest{OrgID: acme.ID})
		expect(t, rec, http.StatusOK, "")
		return decode[gatewayapi.ShareHeartbeatResponse](t, rec)
	}
	if b := beat(); !b.Continue || b.Mode != "observe" {
		t.Fatalf("heartbeat: %+v", b)
	}

	// Control: the owner's choice, within the organization's.
	patch := base + "/shares/" + sh.ID.String()
	expect(t, bobS.do(http.MethodPatch, patch, `{"mode":"control"}`), http.StatusOK, "")
	if b := beat(); !b.Continue || b.Mode != "control" {
		t.Fatalf("control: %+v", b)
	}
	// What the guest typed is attributed to their invitation.
	now := time.Now()
	expect(t, gw.post("/connections/"+g.ID.String()+"/commands", gatewayapi.CommandsRequest{OrgID: acme.ID, Items: []gatewayapi.CommandItem{
		{ID: uuid.Must(uuid.NewV7()), Channel: 1, Source: "terminal", Command: "uptime", StartedAt: now, TypedBy: []uuid.UUID{sh.ID}}}}),
		http.StatusNoContent, "")
	rec = aliceS.do(http.MethodGet, base+"/commands?user=Jean", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"username":"Jean, Acme support (guest)"`) {
		t.Fatalf("history: %s", rec.Body.String())
	}
	// The organization lowers its setting: control ends, then the link.
	expect(t, aliceS.do(http.MethodPatch, base, `{"guest_shares":"observe"}`), http.StatusOK, "")
	if b := beat(); !b.Continue || b.Mode != "observe" || !b.ControlRefused {
		t.Fatalf("observe only: %+v", b)
	}
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"Paul","mode":"control"}`), http.StatusForbidden, "GUEST_CONTROL_OFF")
	expect(t, aliceS.do(http.MethodPatch, base, `{"guest_shares":"off"}`), http.StatusOK, "")
	if b := beat(); b.Continue || b.Reason != "access_revoked" {
		t.Fatalf("guests off: %+v", b)
	}
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"Paul"}`), http.StatusForbidden, "GUEST_LINKS_OFF")
	rec = anon("/guest/state", `{`+tok+claim+`}`)
	if !strings.Contains(rec.Body.String(), `"reason":"guests_off"`) {
		t.Fatalf("state off: %s", rec.Body.String())
	}
	expect(t, gw.post("/shares/"+j.ID.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID, Reason: "access_revoked"}), http.StatusNoContent, "")
	expect(t, aliceS.do(http.MethodPatch, base, `{"guest_shares":"control"}`), http.StatusOK, "")

	// Revoked: the guest's page says so, and no ticket is given.
	expect(t, bobS.do(http.MethodPost, patch+"/revoke", ""), http.StatusOK, "")
	rec = anon("/guest/state", `{`+tok+claim+`}`)
	if !strings.Contains(rec.Body.String(), `"reason":"share_revoked"`) {
		t.Fatalf("state revoked: %s", rec.Body.String())
	}
	expect(t, anon("/guest/tickets", `{`+tok+claim+`}`), http.StatusConflict, "SHARE_ENDED")
	expect(t, anon("/guest/claim", `{`+tok+`}`), http.StatusNotFound, "")

	// At most five guest links in force per connection.
	for i := range connect.MaxGuests {
		expect(t, bobS.do(http.MethodPost, guests, `{"name":"G`+string(rune('a'+i))+`"}`), http.StatusCreated, "")
	}
	expect(t, bobS.do(http.MethodPost, guests, `{"name":"Gz"}`), http.StatusConflict, "GUEST_LIMIT")

	recs, _, err := audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	guestActor := 0
	for _, r := range recs {
		e := string(r.Envelope)
		for _, s := range []string{connect.ShareGuestInvited, connect.ShareGuestOpened, connect.ShareGuestRefused, connect.ShareGuestAdmitted,
			connect.ShareJoined, connect.ShareLeft, connect.ShareControlGranted, connect.ShareRevoked} {
			if strings.Contains(e, `"`+s+`"`) {
				count[s]++
			}
		}
		if strings.Contains(e, `"type":"guest"`) {
			guestActor++
		}
	}
	if count[connect.ShareGuestInvited] != 6 || count[connect.ShareGuestOpened] != 1 || count[connect.ShareGuestRefused] != 2 ||
		count[connect.ShareGuestAdmitted] != 1 || count[connect.ShareJoined] != 1 || count[connect.ShareLeft] != 1 ||
		count[connect.ShareControlGranted] != 1 || count[connect.ShareRevoked] != 1 || guestActor != 5 {
		t.Fatalf("audited: %v, guest actor %d", count, guestActor)
	}
}
