// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/recstore"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// bucketServer is a small S3 server: path-style buckets, no versions.
type bucketServer struct {
	mu      sync.Mutex
	objects map[string][]byte // bucket/key
	key     string            // the access key it takes
	refuse  bool              // deletions
}

func (b *bucketServer) has(bucket, key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.objects[bucket+"/"+key]
	return ok
}

func (b *bucketServer) set(bucket, key string, v []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.objects[bucket+"/"+key] = v
}

func (b *bucketServer) refusing(v bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refuse = v
}

func (b *bucketServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	b.mu.Lock()
	defer b.mu.Unlock()
	no := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<Error><Code>"+code+"</Code></Error>")
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case !strings.Contains(r.Header.Get("Authorization"), "Credential="+b.key+"/"):
		no(http.StatusForbidden, "InvalidAccessKeyId")
	case bucket == "absent-bucket":
		no(http.StatusNotFound, "NoSuchBucket")
	case r.URL.Query().Has("versions"):
		no(http.StatusNotImplemented, "NotImplemented")
	case key == "" && r.Method == http.MethodGet:
		_, _ = io.WriteString(w, "<ListBucketResult></ListBucketResult>")
	case key == "":
	case r.Method == http.MethodPut:
		b.objects[bucket+"/"+key] = body
	case r.Method == http.MethodDelete && b.refuse:
		no(http.StatusForbidden, "AccessDenied")
	case r.Method == http.MethodDelete:
		delete(b.objects, bucket+"/"+key)
		w.WriteHeader(http.StatusNoContent)
	default:
		v, ok := b.objects[bucket+"/"+key]
		if !ok {
			no(http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(v)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(v)
		}
	}
}

// The storage of recordings chosen in the console (ADR-0166): who may
// choose it, what the gateways are told, replays wherever a recording is,
// the move with its safeguards, retention and erasure in the chosen bucket.
func TestRecordingStorageConsole(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "eve", authz.RoleOrgAuditor)
	a.user(acme.ID, "oscar", authz.RoleOrgOperator)
	bob := a.user(acme.ID, "bob", "")
	root, watcher, alice, eve := a.login("root"), a.login("watcher"), a.login("alice"), a.login("eve")

	s3 := &bucketServer{objects: map[string][]byte{}, key: "ACCESS"}
	srv := httptest.NewTLSServer(s3)
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	// example.com and 127.0.0.1 are both names of the server.
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	own, err := objectstore.New(&objectstore.Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "own-bucket", PathStyle: true, CAPEM: ca,
		AccessKey: "ACCESS", SecretKey: "own secret"})
	if err != nil {
		t.Fatal(err)
	}

	v := &wrappingVault{recordingVault: recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}}
	inv := inventory.New(a.db)
	keys := &memKeys{keys: map[string][]byte{}}
	recs := recstore.New(a.db, plainSeal{}, own, dial, log)
	conns := connect.New(a.db, inv)
	conns.Vault, conns.Objects, conns.Storages = v, own, recs
	conns.Replayer = &connect.Replayer{Objects: own, Keys: keys}
	a.srv.Connections, a.srv.Vault, a.srv.RecordingStorage = conns, v, recs
	mux := http.NewServeMux()
	peer := sshGateway
	(&gatewayapi.Handler{Auth: a.auth, Connect: conns, Log: log, RecordingStorage: recs.Location,
		Peer: func(*http.Request) string { return peer }}).Register(mux)
	gw := &gatewayClient{t: t, mux: mux}
	where := func() recstorage.Location {
		t.Helper()
		rec := gw.post(recstorage.Path, struct{}{})
		expect(t, rec, http.StatusOK, "")
		return decode[recstorage.Location](t, rec)
	}

	base := "/api/v1/orgs/" + acme.ID.String()
	rec := alice.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux","protocols":[{"name":"ssh","port":22}]}`)
	expect(t, rec, http.StatusCreated, "")
	web01 := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPost, base+"/assets/"+web01.String()+"/accounts", `{"username":"root","credential_type":"password"}`)
	expect(t, rec, http.StatusCreated, "")
	if _, err := inv.SetSecret(ctx, v, acme.ID, decodeID(t, rec.Body.String()), inventory.Secret{Password: "target password"}); err != nil {
		t.Fatal(err)
	}
	expect(t, alice.do(http.MethodPost, base+"/access-policies",
		`{"name":"ops","effect":"allow","protocols":["ssh"],"subjects":{"users":["`+bob.ID.String()+`"]},"targets":{"assets":["`+web01.String()+`"]}}`),
		http.StatusCreated, "")
	rec = gw.post("/login", gatewayapi.LoginRequest{Username: "bob", Password: "password of bob", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	rec = gw.post("/connections", gatewayapi.ConnectionRequest{Session: decode[gatewayapi.SessionResponse](t, rec).Session,
		Account: "root", Asset: "web-01", Protocol: "ssh", ClientAddress: "192.0.2.10"})
	expect(t, rec, http.StatusOK, "")
	conn := decode[gatewayapi.Grant](t, rec).ID
	expect(t, gw.post("/connections/"+conn.String()+"/start", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	key := func(channel int) string { return connect.RecordingObjectKey(acme.ID, conn, channel) }
	// record stores a recording as a gateway does, in bucket.
	record := func(channel int, bucket, storage string) int {
		t.Helper()
		obj, ct := sealRecording(t, keys, acme.ID, conn, channel, "ran: uptime\r\n")
		s3.set(bucket, key(channel), obj)
		var id uuid.UUID
		if storage != "" {
			id = uuid.MustParse(storage)
		}
		at := time.Now().Add(-time.Minute).UTC()
		return gw.post("/connections/"+conn.String()+"/recordings", gatewayapi.RecordingRequest{OrgID: acme.ID, Channel: channel, KeyCiphertext: ct,
			Size: int64(len(obj)), SHA256: sha(obj), StartedAt: at, EndedAt: at.Add(time.Second), StorageID: id}).Code
	}
	replays := func(channel int) {
		t.Helper()
		rec := eve.do(http.MethodGet, base+"/connections/"+conn.String()+"/recordings/"+strconv.Itoa(channel), "")
		expect(t, rec, http.StatusOK, "")
		if !strings.Contains(rec.Body.String(), "ran: uptime") {
			t.Fatalf("replay of %d: %s", channel, rec.Body)
		}
	}
	const page = "/api/v1/installation/recording-storage"
	settings := func() apigen.RecordingStorage {
		t.Helper()
		rec := watcher.do(http.MethodGet, page, "")
		expect(t, rec, http.StatusOK, "")
		if strings.Contains(rec.Body.String(), "the secret") {
			t.Fatalf("the secret key is given back: %s", rec.Body)
		}
		return decode[apigen.RecordingStorage](t, rec)
	}
	bucket := func(endpoint, name, access, secret string) string {
		if secret != "" {
			secret = `,"secret_key":"` + secret + `"`
		}
		return `{"endpoint":"` + endpoint + `","region":"","bucket":"` + name + `","prefix":"rec/","path_style":true,"ca_pem":"` +
			strings.ReplaceAll(ca, "\n", `\n`) + `","access_key":"` + access + `"` + secret + `}`
	}
	choose := func(b string) string { return `{"kind":"s3","s3":` + b + `}` }

	// The installation's own storage at first.
	if st := settings(); !st.Enabled || st.Kind != apigen.RecordingStorageKindInstallation || st.S3 != nil || st.Move.State != "idle" {
		t.Fatalf("at first: %+v", st)
	}
	if l := where(); l != (recstorage.Location{}) {
		t.Fatalf("at first: %+v", l)
	}
	for c := 1; c <= 3; c++ {
		if code := record(c, "own-bucket", ""); code != http.StatusNoContent {
			t.Fatalf("record: %d", code)
		}
	}

	// Who may, and what is refused.
	good := bucket(srv.URL, "far-bucket", "ACCESS", "the secret")
	for _, s := range []*session{watcher, alice} {
		expect(t, s.do(http.MethodPut, page, choose(good)), http.StatusForbidden, "")
		expect(t, s.do(http.MethodPost, page+"/test", good), http.StatusForbidden, "")
		expect(t, s.do(http.MethodPost, page+"/move", ""), http.StatusForbidden, "")
		expect(t, s.do(http.MethodDelete, page+"/move", ""), http.StatusForbidden, "")
	}
	expect(t, alice.do(http.MethodGet, page, ""), http.StatusForbidden, "")
	expect(t, root.do(http.MethodPut, page, choose(bucket(srv.URL, "far-bucket", "ACCESS", ""))), http.StatusBadRequest, "")
	expect(t, root.do(http.MethodPut, page, `{"kind":"s3"}`), http.StatusBadRequest, "")
	for _, e := range []string{"http://s3.example", "https://u:p@s3.example", "https://s3.example/path", "s3.example", "https://s3.example?x=1"} {
		expect(t, root.do(http.MethodPut, page, choose(bucket(e, "far-bucket", "ACCESS", "x"))), http.StatusBadRequest, "")
	}
	expect(t, root.do(http.MethodPut, page, choose(bucket(srv.URL, "absent-bucket", "ACCESS", "the secret"))), http.StatusConflict, "STORAGE_REFUSED")
	expect(t, root.do(http.MethodPut, page, choose(bucket(srv.URL, "far-bucket", "WRONG", "the secret"))), http.StatusConflict, "STORAGE_REFUSED")
	if where().ID != "" {
		t.Fatal("a refused bucket was chosen")
	}
	rec = root.do(http.MethodPost, page+"/test", bucket(srv.URL, "far-bucket", "WRONG", "the secret"))
	expect(t, rec, http.StatusOK, "")
	if r := decode[apigen.RecordingStorageTestResult](t, rec); r.Ok || r.Error == nil {
		t.Fatalf("test with a wrong key: %+v", r)
	}

	// Chosen: the gateways are told, nobody else.
	expect(t, root.do(http.MethodPut, page, choose(good)), http.StatusOK, "")
	st := settings()
	if st.Kind != apigen.RecordingStorageKindS3 || st.S3.Bucket != "far-bucket" || st.S3.Prefix != "rec" || st.S3.Region != "us-east-1" ||
		st.Elsewhere != 3 || !st.CanDelete || st.UpdatedBy == nil || *st.UpdatedBy != "root" {
		t.Fatalf("chosen: %+v", st)
	}
	l := where()
	if l.ID == "" || l.SecretKey != "the secret" || l.Bucket != "far-bucket" {
		t.Fatalf("told to the gateway: %+v", l)
	}
	for _, p := range []string{"spiffe://bastionos/module/x", "spiffe://bastionos/entry", ""} {
		peer = p
		expect(t, gw.post(recstorage.Path, struct{}{}), http.StatusForbidden, "")
	}
	peer = sshGateway
	// The secret is kept for the same service and key only.
	expect(t, root.do(http.MethodPut, page, choose(bucket(srv.URL, "far-bucket", "ACCESS", ""))), http.StatusOK, "")
	expect(t, root.do(http.MethodPut, page, choose(bucket("https://example.com", "far-bucket", "ACCESS", ""))), http.StatusBadRequest, "")
	if where().ID != l.ID {
		t.Fatal("the same bucket took another id")
	}

	// A recording is replayed where it is.
	if code := record(4, "far-bucket/rec", l.ID); code != http.StatusNoContent {
		t.Fatalf("record: %d", code)
	}
	if code := record(5, "far-bucket/rec", uuid.NewString()); code != http.StatusBadRequest {
		t.Fatalf("an unknown storage: %d", code)
	}
	s3.mu.Lock()
	delete(s3.objects, "far-bucket/rec/"+key(5)) // refused: no row speaks of it
	s3.mu.Unlock()
	replays(1)
	replays(4)

	// The move. The object of 3 was altered: it stays, and is not declared
	// moved.
	s3.set("own-bucket", key(3), []byte("altered"))
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusConflict, "")
	pass := func() {
		t.Helper()
		if again, err := recs.MovePass(ctx); again || err != nil {
			t.Fatalf("pass: %v %v", again, err)
		}
	}
	pass()
	st = settings()
	if st.Move.State != "failed" || st.Move.Moved != 2 || st.Move.Failed != 1 || st.Elsewhere != 1 || st.FormerCopies != 0 {
		t.Fatalf("moved: %+v", st)
	}
	for c := 1; c <= 3; c++ {
		if s3.has("own-bucket", key(c)) != (c == 3) || s3.has("far-bucket", "rec/"+key(c)) != (c != 3) {
			t.Fatalf("recording %d is not where it should be", c)
		}
	}
	replays(1)
	replays(2)

	// The same bucket under another name: nothing is copied, and above all
	// nothing is deleted.
	expect(t, root.do(http.MethodPut, page, choose(bucket("https://example.com", "far-bucket", "ACCESS", "the secret"))), http.StatusOK, "")
	alias := where().ID
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	pass()
	if st = settings(); st.Elsewhere != 1 || st.FormerCopies != 0 || alias == l.ID {
		t.Fatalf("alias: %+v", st)
	}
	for _, c := range []int{1, 2, 4} {
		replays(c)
	}

	// Back to the installation's storage, while the bucket refuses to
	// delete: the recordings are moved, their former copies noted.
	s3.refusing(true)
	expect(t, root.do(http.MethodPut, page, `{"kind":"installation"}`), http.StatusOK, "")
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	pass()
	if st = settings(); st.Kind != apigen.RecordingStorageKindInstallation || st.Elsewhere != 0 || st.FormerCopies != 3 || st.Move.State != "failed" || !s3.has("far-bucket", "rec/"+key(1)) {
		t.Fatalf("refused deletions: %+v", st)
	}
	replays(1)
	// Moved again to the bucket that kept a copy, deletions still refused:
	// the copy noted is now the one left behind.
	expect(t, root.do(http.MethodPut, page, choose(bucket("https://example.com", "far-bucket", "ACCESS", ""))), http.StatusOK, "")
	if st = settings(); st.CanDelete {
		t.Fatalf("a bucket that refuses deletions: %+v", st)
	}
	s3.refusing(false)
	// Stopped before anything moved.
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	expect(t, root.do(http.MethodDelete, page+"/move", ""), http.StatusOK, "")
	pass()
	if st = settings(); st.Move.State != "stopped" || st.Move.Moved != 0 || !s3.has("own-bucket", key(1)) {
		t.Fatalf("stopped: %+v", st)
	}
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	pass()
	if st = settings(); st.FormerCopies != 0 || st.Elsewhere != 1 || s3.has("own-bucket", key(1)) {
		t.Fatalf("moved back: %+v", st)
	}
	replays(1)

	// Retention: its process cannot open the bucket, the control plane does
	// it.
	expect(t, gw.post("/connections/"+conn.String()+"/end", gatewayapi.StateRequest{OrgID: acme.ID}), http.StatusNoContent, "")
	if err := a.db.InOrgAsOwner(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE recordings SET started_at = now() - interval '9 days', ended_at = now() - interval '9 days' WHERE org_id = $1 AND channel = 2", acme.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := connect.PurgeRecordings(ctx, a.db, own, acme.ID, time.Now().Add(-8*24*time.Hour), true)
	if err != nil || p.Due != 1 || p.Purged != 0 || p.Handed != 1 {
		t.Fatalf("retention: %+v %v", p, err)
	}
	s3.refusing(true)
	if n, err := conns.PurgeRequested(ctx); err == nil || n != 0 || !s3.has("far-bucket", "rec/"+key(2)) {
		t.Fatalf("purge refused: %d %v", n, err)
	}
	s3.refusing(false)
	if n, err := conns.PurgeRequested(ctx); err != nil || n != 1 || s3.has("far-bucket", "rec/"+key(2)) {
		t.Fatalf("purge: %d %v", n, err)
	}
	expect(t, eve.do(http.MethodGet, base+"/connections/"+conn.String()+"/recordings/2", ""), http.StatusConflict, "")

	// Erased with its asset: in the bucket, and the copy left behind.
	s3.refusing(true)
	expect(t, root.do(http.MethodPut, page, `{"kind":"installation"}`), http.StatusOK, "")
	expect(t, root.do(http.MethodPost, page+"/move", ""), http.StatusOK, "")
	pass()
	s3.refusing(false)
	if !s3.has("own-bucket", key(1)) || !s3.has("far-bucket", "rec/"+key(1)) {
		t.Fatal("want both copies before the erasure")
	}
	expect(t, alice.do(http.MethodPatch, base+"/assets/"+web01.String(), `{"status":"disabled"}`), http.StatusOK, "")
	rec = a.login("oscar").do(http.MethodPost, base+"/assets/"+web01.String()+"/deletion-requests", `{"reason":"replaced","history":"erase"}`)
	expect(t, rec, http.StatusCreated, "")
	expect(t, alice.do(http.MethodPost, base+"/asset-deletion-requests/"+decodeID(t, rec.Body.String()).String()+"/approve", ""), http.StatusOK, "")
	if n, err := conns.EraseHistory(ctx); err != nil || n != 1 {
		t.Fatalf("erased: %d %v", n, err)
	}
	s3.mu.Lock()
	for k := range s3.objects {
		if strings.Contains(k, "recordings/") {
			t.Errorf("left after the erasure: %s", k)
		}
	}
	s3.mu.Unlock()

	// Audited, without the keys.
	events, _, err := auditList(ctx, a, store.SystemOrgID)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(events, "\n")
	if strings.Count(all, recstore.Changed) == 0 || strings.Count(all, recstore.MoveChanged) == 0 || strings.Contains(all, "the secret") {
		t.Error("audit of the storage")
	}
}
