// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// memObjects is an in-memory object store.
type memObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
	down    bool
	refuse  bool // deletions refused, as under Object Lock
}

func (m *memObjects) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refuse {
		return errors.New("AccessDenied: object is locked")
	}
	delete(m.objects, key)
	return nil
}

func (m *memObjects) Erase(ctx context.Context, key string) error { return m.Delete(ctx, key) }

func (m *memObjects) Get(_ context.Context, key string) (io.ReadCloser, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return nil, 0, errors.New("connection refused")
	}
	b, ok := m.objects[key]
	if !ok {
		return nil, 0, objectstore.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
}

func (m *memObjects) put(key string, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = b
}

// memKeys decrypts the data keys it made, for their organization only.
type memKeys struct {
	mu   sync.Mutex
	keys map[string][]byte // org + ciphertext
	down bool
}

func (k *memKeys) make(org string) (key []byte, ciphertext string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	key = make([]byte, recording.KeySize)
	_, _ = rand.Read(key)
	ciphertext = "vault:v1:" + hex.EncodeToString(key[:12])
	k.keys[org+ciphertext] = append([]byte(nil), key...)
	return key, ciphertext
}

func (k *memKeys) DecryptKey(_ context.Context, org, ciphertext string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.down {
		return nil, errors.New("openbao unavailable")
	}
	key, ok := k.keys[org+ciphertext]
	if !ok {
		return nil, errors.New("decryption failed")
	}
	return append([]byte(nil), key...), nil
}

// sealRecording writes a recording of the channel as a gateway would.
func sealRecording(t *testing.T, keys *memKeys, org, conn uuid.UUID, channel int, output string) ([]byte, string) {
	t.Helper()
	key, ct := keys.make(org.String())
	var buf bytes.Buffer
	w, err := recording.NewWriter(&buf, key, recording.Meta{Org: org.String(), Connection: conn.String(), Channel: channel,
		KeyCiphertext: ct, KeyContext: openbao.RecordingContext(org.String()), Started: time.Now().UTC()},
		recording.Header{Width: 80, Height: 24, Command: "uptime"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Output([]byte(output)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), ct
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type recordingBody struct {
	ID        uuid.UUID  `json:"id"`
	Channel   int        `json:"channel"`
	Status    string     `json:"status"`
	SizeBytes int64      `json:"size_bytes"`
	PurgedAt  *time.Time `json:"purged_at"`
}

// TestSessionRecordings covers the gateway's report, the list and the
// audited replay of recordings (EP-SSH-04).
func TestSessionRecordings(t *testing.T) {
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

	objects := &memObjects{objects: map[string][]byte{}}
	keys := &memKeys{keys: map[string][]byte{}}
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
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: token, Account: "root", Asset: "web-01", Protocol: "ssh",
		ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	id := decode[gatewayapi.Grant](t, rec).ID
	report := func(r gatewayapi.RecordingRequest) *httptest.ResponseRecorder {
		r.OrgID = acme.ID
		return gw.post("/connections/"+id.String()+"/recordings", r)
	}
	recs := base + "/connections/" + id.String() + "/recordings"

	obj1, ct1 := sealRecording(t, keys, acme.ID, id, 1, "ran: uptime\r\n")
	started := time.Now().Add(-time.Minute).UTC()
	good := gatewayapi.RecordingRequest{Channel: 1, KeyCiphertext: ct1, Size: int64(len(obj1)), SHA256: sha(obj1),
		StartedAt: started, EndedAt: started.Add(30 * time.Second)}

	// Nothing was relayed yet: nothing to record.
	expect(t, report(good), http.StatusConflict, "CONNECTION_STATE")
	expect(t, gw.post("/connections/"+id.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")

	// Malformed reports.
	for _, bad := range []func(r *gatewayapi.RecordingRequest){
		func(r *gatewayapi.RecordingRequest) { r.Channel = 0 },
		func(r *gatewayapi.RecordingRequest) { r.KeyCiphertext = "plaintext key" },
		func(r *gatewayapi.RecordingRequest) { r.SHA256 = "" },
		func(r *gatewayapi.RecordingRequest) { r.Size = -1 },
		func(r *gatewayapi.RecordingRequest) { r.EndedAt = r.StartedAt.Add(-time.Second) },
		func(r *gatewayapi.RecordingRequest) { r.Failed = true },
	} {
		r := good
		bad(&r)
		expect(t, report(r), http.StatusBadRequest, "")
	}
	// Only the gateway that holds the connection reports.
	peer = "spiffe://bastionos/gateway/ssh/gw-1"
	expect(t, report(good), http.StatusConflict, "CONNECTION_STATE")
	peer = sshGateway

	objects.put(connect.RecordingObjectKey(acme.ID, id, 1), obj1)
	expect(t, report(good), http.StatusNoContent, "")
	expect(t, report(good), http.StatusConflict, "CONNECTION_STATE") // once per channel
	_, ct2 := keys.make(acme.ID.String())
	expect(t, report(gatewayapi.RecordingRequest{Channel: 2, Failed: true, KeyCiphertext: ct2, StartedAt: started, EndedAt: started}),
		http.StatusNoContent, "")

	// The list: auditors and administrators of the organization only.
	rec = eve.do(http.MethodGet, recs, "")
	expect(t, rec, http.StatusOK, "")
	list := decode[struct {
		Items []recordingBody `json:"items"`
	}](t, rec)
	if len(list.Items) != 2 || list.Items[0].Channel != 1 || list.Items[0].Status != "stored" ||
		list.Items[0].SizeBytes != int64(len(obj1)) || list.Items[1].Status != "failed" {
		t.Fatalf("list: %s", rec.Body)
	}
	expect(t, bobC.do(http.MethodGet, recs, ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, recs, ""), http.StatusNotFound, "")
	expect(t, zed.do(http.MethodGet, "/api/v1/orgs/"+beta.ID.String()+"/connections/"+id.String()+"/recordings", ""),
		http.StatusNotFound, "")
	expect(t, eve.do(http.MethodGet, base+"/connections/"+uuid.NewString()+"/recordings", ""), http.StatusNotFound, "")

	// Without object storage and OpenBao, nothing replays.
	expect(t, eve.do(http.MethodGet, recs+"/1", ""), http.StatusConflict, "RECORDING_UNAVAILABLE")
	conns.Replayer = &connect.Replayer{Objects: objects, Keys: keys}

	// The replay.
	rec = eve.do(http.MethodGet, recs+"/1", "")
	expect(t, rec, http.StatusOK, "")
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-asciicast" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", rec.Header())
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"command":"uptime"`) || !strings.Contains(lines[1], `"ran: uptime\r\n"`) {
		t.Fatalf("replay: %q", rec.Body.String())
	}
	expect(t, bobC.do(http.MethodGet, recs+"/1", ""), http.StatusForbidden, "")
	expect(t, zed.do(http.MethodGet, recs+"/1", ""), http.StatusNotFound, "")
	expect(t, eve.do(http.MethodGet, recs+"/2", ""), http.StatusConflict, "RECORDING_UNAVAILABLE")
	expect(t, eve.do(http.MethodGet, recs+"/3", ""), http.StatusNotFound, "")

	// Storage or OpenBao down: retry later.
	objects.down = true
	expect(t, eve.do(http.MethodGet, recs+"/1", ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	objects.down = false
	keys.down = true
	expect(t, eve.do(http.MethodGet, recs+"/1", ""), http.StatusServiceUnavailable, "UNAVAILABLE")
	keys.down = false

	// A damaged, truncated, swapped or missing object is refused.
	key1 := connect.RecordingObjectKey(acme.ID, id, 1)
	other, _ := sealRecording(t, keys, acme.ID, id, 2, "ran: uptime\r\n")
	flipped := append([]byte(nil), obj1...)
	flipped[len(flipped)-5] ^= 1
	for name, b := range map[string][]byte{
		"truncated": obj1[:len(obj1)-1],
		"flipped":   flipped,
		"other":     other,
		"same size": append(append([]byte(nil), obj1[:len(obj1)-3]...), 0, 0, 0),
	} {
		objects.put(key1, b)
		if rec := eve.do(http.MethodGet, recs+"/1", ""); rec.Code != http.StatusConflict ||
			!strings.Contains(rec.Body.String(), "RECORDING_CORRUPT") {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	objects.mu.Lock()
	delete(objects.objects, key1)
	objects.mu.Unlock()
	expect(t, eve.do(http.MethodGet, recs+"/1", ""), http.StatusConflict, "RECORDING_CORRUPT")

	// Each replay attempt is audited, by the viewer, about Bob's session.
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
		if env.Schema != connect.RecordingReplayed {
			continue
		}
		n++
		if env.Actor.ID != eveU.ID.String() || env.Data["user_id"] != bob.ID.String() || env.Data["connection_id"] != id.String() ||
			env.Data["channel"] != float64(1) {
			t.Fatalf("event: %s", r.Envelope)
		}
	}
	if n != 8 {
		t.Fatalf("%d replay events", n)
	}

	// Retention (ADR-0082). A dry run only counts.
	objects.put(key1, obj1)
	future := time.Now().Add(time.Hour)
	out, err := purgeRecordings(ctx, a.db, objects, "acme", future, false)
	if err != nil || len(out) != 1 || out[0].Due != 2 || out[0].Purged != 0 || out[0].Applied {
		t.Fatalf("dry run: %+v %v", out, err)
	}
	// Nothing ended before a day ago.
	if out, err := purgeRecordings(ctx, a.db, objects, "acme", time.Now().Add(-24*time.Hour), true); err != nil || out[0].Due != 0 {
		t.Fatalf("nothing due: %+v %v", out, err)
	}
	// The bucket refuses the deletion: that recording is kept; the failed
	// one, which has no object, is purged.
	objects.refuse = true
	out, err = purgeRecordings(ctx, a.db, objects, "acme", future, true)
	if err != nil || out[0].Purged != 1 || out[0].Refused != 1 || out[0].Error == "" {
		t.Fatalf("refused: %+v %v", out, err)
	}
	if _, _, err := objects.Get(ctx, key1); err != nil {
		t.Fatalf("refused object deleted: %v", err)
	}
	objects.refuse = false
	out, err = purgeRecordings(ctx, a.db, objects, "acme", future, true)
	if err != nil || out[0].Due != 1 || out[0].Purged != 1 || out[0].PurgedBytes != int64(len(obj1)) || out[0].Refused != 0 {
		t.Fatalf("purge: %+v %v", out, err)
	}
	if _, _, err := objects.Get(ctx, key1); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("object kept: %v", err)
	}
	// The rows stay, purged, and cannot be replayed.
	rec = eve.do(http.MethodGet, recs, "")
	expect(t, rec, http.StatusOK, "")
	listed := decode[struct {
		Items []recordingBody `json:"items"`
	}](t, rec).Items
	if len(listed) != 2 {
		t.Fatalf("recordings: %+v", listed)
	}
	for _, r := range listed {
		if r.Status != connect.RecordingPurged || r.PurgedAt == nil {
			t.Fatalf("not purged: %+v", r)
		}
	}
	expect(t, eve.do(http.MethodGet, recs+"/1", ""), http.StatusConflict, "RECORDING_UNAVAILABLE")
	// Again: nothing is due.
	if out, err := purgeRecordings(ctx, a.db, objects, "acme", future, true); err != nil || out[0].Due != 0 || out[0].Purged != 0 {
		t.Fatalf("again: %+v %v", out, err)
	}
	// Each batch purged is audited, by the system.
	events, _, err = audit.List(ctx, a.db, acme.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	purged := 0.0
	for _, r := range events {
		var env audit.Envelope
		if err := json.Unmarshal(r.Envelope, &env); err != nil {
			t.Fatal(err)
		}
		if env.Schema == connect.RecordingsPurged {
			if env.Actor.Type != audit.ActorSystem {
				t.Fatalf("event: %s", r.Envelope)
			}
			purged += env.Data["purged"].(float64)
		}
	}
	if purged != 2 {
		t.Fatalf("%v recordings purged in the audit", purged)
	}
}
