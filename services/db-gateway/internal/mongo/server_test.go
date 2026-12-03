// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

const testUser = "bob#app@mongo"

// fakeCP is the control plane: one token, for one user name.
type fakeCP struct {
	mu         sync.Mutex
	grant      dbcore.Grant
	n          int
	started    []string
	ended      map[string]string
	commands   []string
	redacted   int
	policies   map[string]string // command -> action of the policy that matched
	terminate  bool
	recordDown bool
}

func (c *fakeCP) Database(_ context.Context, token, user, _ string) (dbcore.Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if token == "bdt_denied" {
		return dbcore.Grant{}, &dbcore.APIError{Status: 403, Code: "ACCESS_DENIED"}
	}
	if token != "bdt_good" || user != testUser {
		return dbcore.Grant{}, &dbcore.APIError{Status: 401, Code: "UNAUTHENTICATED"}
	}
	c.n++
	g := c.grant
	g.ID = fmt.Sprintf("conn-%d", c.n)
	return g, nil
}

func (c *fakeCP) Start(_ context.Context, g dbcore.Grant) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = append(c.started, g.ID)
	return nil
}

func (c *fakeCP) End(_ context.Context, g dbcore.Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended[g.ID] = reason
	return nil
}

func (c *fakeCP) Heartbeat(context.Context, dbcore.Grant) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminate, nil
}

func (c *fakeCP) Commands(_ context.Context, _ dbcore.Grant, items []dbcore.CommandItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recordDown {
		return errors.New("control plane unreachable")
	}
	for _, it := range items {
		if it.Source != "mongodb" || it.Channel != 1 || it.ID == "" {
			return errors.New("bad item")
		}
		c.commands = append(c.commands, it.Command)
		if it.Redacted {
			c.redacted++
		}
		if it.Policy != nil {
			c.policies[it.Command] = it.Policy.Action
		}
	}
	return nil
}

func (c *fakeCP) snapshot() (map[string]string, []string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.ended), append([]string(nil), c.commands...), c.redacted
}

// recorded reports whether a recorded command starts with prefix.
func (c *fakeCP) recorded(prefix string) string {
	_, cmds, _ := c.snapshot()
	for _, cmd := range cmds {
		if strings.HasPrefix(cmd, prefix) {
			return cmd
		}
	}
	return ""
}

type fakeVault struct{ password string }

func (v fakeVault) UnwrapKV(context.Context, openbao.WrappedSecret) (map[string]string, error) {
	return map[string]string{"password": v.password}, nil
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

type harness struct {
	cp     *fakeCP
	addr   string
	cancel context.CancelFunc // stops the gateway
	done   chan struct{}      // closed once Serve returned
}

// newHarness runs a gateway in front of the MongoDB server (FerretDB in
// the tests) of BASTION_TEST_MONGODB_ADDR, whose user
// BASTION_TEST_MONGODB_USER (in admin) has the password
// BASTION_TEST_MONGODB_PASSWORD.
func newHarness(t *testing.T, policies ...cmdpolicy.Rule) *harness {
	t.Helper()
	addr := os.Getenv("BASTION_TEST_MONGODB_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_MONGODB_ADDR not set")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{ended: map[string]string{}, policies: map[string]string{}, grant: dbcore.Grant{
		OrgID: "org", AssetName: "mongo", Address: host, Port: p, Username: os.Getenv("BASTION_TEST_MONGODB_USER"),
		CredentialType: "password", ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: policies,
	}}
	srv := &Server{CP: cp, Vault: fakeVault{password: os.Getenv("BASTION_TEST_MONGODB_PASSWORD")}, TLS: selfSigned(t),
		Log: slog.New(slog.DiscardHandler), HeartbeatInterval: 50 * time.Millisecond}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, ln)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &harness{cp: cp, addr: ln.Addr().String(), cancel: cancel, done: done}
}

// driver is the official Go driver signed in through the gateway as user
// with token, by mechanism.
func (h *harness) driver(t *testing.T, mechanism, user, token string) *mongo.Client {
	t.Helper()
	cred := options.Credential{AuthMechanism: mechanism, AuthSource: "$external", Username: user, Password: token}
	if mechanism != "PLAIN" {
		cred.AuthSource = "admin"
	}
	opts := options.Client().ApplyURI("mongodb://" + h.addr + "/?directConnection=true").SetAuth(cred).
		SetTLSConfig(&tls.Config{InsecureSkipVerify: true}). // #nosec G402 -- the test gateway's certificate is self-signed
		SetServerSelectionTimeout(5 * time.Second).SetTimeout(10 * time.Second).SetAppName("gateway-test")
	c, err := mongo.Connect(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

// raw speaks the wire protocol to the gateway, over TLS.
type raw struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	id   int32
}

func (h *harness) raw(t *testing.T) *raw {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- self-signed in the test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &raw{t: t, conn: conn, r: bufio.NewReader(conn)}
}

// send writes an OP_MSG of d and returns its requestID.
func (c *raw) send(d bson.D, flags uint32) int32 {
	c.t.Helper()
	c.id++
	if _, err := c.conn.Write(encodeMsg(c.id, 0, flags, doc(c.t, d))); err != nil {
		c.t.Fatal(err)
	}
	return c.id
}

// reply reads the next reply and checks it answers id.
func (c *raw) reply(id int32) bson.Raw {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	h, b, err := readMessage(c.r, maxMessage)
	if err != nil {
		c.t.Fatalf("reply: %v", err)
	}
	if h.responseTo != id || h.opCode != opMsg {
		c.t.Fatalf("reply to %d, want %d (op %d)", h.responseTo, id, h.opCode)
	}
	m, err := parseMsg(b)
	if err != nil {
		c.t.Fatal(err)
	}
	return m.body
}

func (c *raw) do(d bson.D) bson.Raw {
	c.t.Helper()
	return c.reply(c.send(d, 0))
}

// closed reports whether the gateway closed the connection.
func (c *raw) closed() bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.r.ReadByte()
	return errors.Is(err, io.EOF)
}

func plain(user, token string) bson.D {
	return bson.D{{Key: "saslStart", Value: int32(1)}, {Key: "mechanism", Value: "PLAIN"},
		{Key: "payload", Value: bson.Binary{Data: []byte("\x00" + user + "\x00" + token)}}, {Key: "$db", Value: "$external"}}
}

func errmsg(r bson.Raw) string {
	s, _ := r.Lookup("errmsg").StringValueOK()
	return s
}

func TestSignIn(t *testing.T) {
	h := newHarness(t)

	// Without TLS, the client is told to use it, as a server's error.
	plainConn, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plainConn.Write(encodeMsg(1, 0, 0, doc(t, bson.D{{Key: "hello", Value: int32(1)}, {Key: "$db", Value: "admin"}}))); err != nil {
		t.Fatal(err)
	}
	_, b, err := readMessage(plainConn, maxMessage)
	_ = plainConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := parseMsg(b); !strings.HasPrefix(errmsg(m.body), "BastionOS requires an encrypted connection") {
		t.Fatalf("plain: %v", m.body)
	}

	// Before sign-in: hello as long as the client asks, ping, nothing else.
	c := h.raw(t)
	for range authAttempts + 2 {
		r := c.do(bson.D{{Key: "hello", Value: int32(1)}, {Key: "$db", Value: "admin"}})
		if v, _ := r.Lookup("maxWireVersion").AsInt64OK(); v != wireVersion || !r.Lookup("isWritablePrimary").Boolean() {
			t.Fatalf("hello: %v", r)
		}
	}
	if r := c.do(bson.D{{Key: "ping", Value: int32(1)}, {Key: "$db", Value: "admin"}}); !isOK(r) {
		t.Fatalf("ping: %v", r)
	}
	if r := c.do(bson.D{{Key: "find", Value: "c"}, {Key: "$db", Value: "shop"}}); errmsg(r) != msgNoAuth {
		t.Fatalf("find: %v", r)
	}
	if r := c.do(plain("bob", "bdt_good")); errmsg(r) != msgUsage || !c.closed() {
		t.Fatalf("usage: %v", r)
	}
	c = h.raw(t)
	if r := c.do(plain(testUser, "bdt_wrong")); errmsg(r) != msgToken || !c.closed() {
		t.Fatalf("wrong token: %v", r)
	}
	c = h.raw(t)
	if r := c.do(plain(testUser, "bdt_denied")); errmsg(r) != msgDenied || !c.closed() {
		t.Fatalf("denied: %v", r)
	}
	// Commands other than hello are counted.
	c = h.raw(t)
	for range authAttempts {
		_ = c.do(bson.D{{Key: "find", Value: "c"}, {Key: "$db", Value: "shop"}})
	}
	if !c.closed() {
		t.Fatal("not closed after the attempts")
	}

	// SCRAM is not what the gateway takes: the driver gets the usage.
	ctx := t.Context()
	scram := h.driver(t, "SCRAM-SHA-256", testUser, "bdt_good")
	if err := scram.Ping(ctx, nil); err == nil || !strings.Contains(err.Error(), "authMechanism PLAIN") {
		t.Fatalf("scram: %v", err)
	}

	// The official driver, with PLAIN.
	cl := h.driver(t, "PLAIN", testUser, "bdt_good")
	coll := cl.Database("gwtest").Collection("orders")
	_ = coll.Drop(ctx)
	if _, err := coll.InsertMany(ctx, []any{bson.D{{Key: "_id", Value: 1}, {Key: "status", Value: "open"}}, bson.D{{Key: "_id", Value: 2}, {Key: "status", Value: "done"}}}); err != nil {
		t.Fatal(err)
	}
	var got bson.M
	if err := coll.FindOne(ctx, bson.D{{Key: "status", Value: "open"}}).Decode(&got); err != nil || got["_id"] != int32(1) {
		t.Fatalf("find: %v %v", got, err)
	}
	// A cursor over several batches: getMore goes through.
	var many []any
	for i := range 250 {
		many = append(many, bson.D{{Key: "_id", Value: 100 + i}})
	}
	if _, err := coll.InsertMany(ctx, many); err != nil {
		t.Fatal(err)
	}
	cur, err := coll.Find(ctx, bson.D{}, options.Find().SetBatchSize(50))
	if err != nil {
		t.Fatal(err)
	}
	var all []bson.M
	if err := cur.All(ctx, &all); err != nil || len(all) != 252 {
		t.Fatalf("cursor: %d %v", len(all), err)
	}
	// The hello clients get once signed in is the server's, standalone.
	var hello bson.M
	if err := cl.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&hello); err != nil {
		t.Fatal(err)
	}
	if hello["setName"] != nil || hello["hosts"] != nil || hello["isWritablePrimary"] != true {
		t.Fatalf("hello: %v", hello)
	}
	// Another sign-in is refused.
	err = cl.Database("admin").RunCommand(ctx, bson.D{{Key: "saslStart", Value: 1}, {Key: "mechanism", Value: "SCRAM-SHA-256"}, {Key: "payload", Value: bson.Binary{}}}).Err()
	if err == nil || !strings.Contains(err.Error(), "Changing the user") {
		t.Fatalf("saslStart: %v", err)
	}
	// Passwords are recorded as ***.
	_ = cl.Database("admin").RunCommand(ctx, bson.D{{Key: "dropUser", Value: "gwprobe"}}).Err()
	if err := cl.Database("admin").RunCommand(ctx, bson.D{{Key: "createUser", Value: "gwprobe"}, {Key: "pwd", Value: "probe-secret"}, {Key: "roles", Value: bson.A{}}}).Err(); err != nil {
		t.Fatal(err)
	}
	_ = cl.Database("admin").RunCommand(ctx, bson.D{{Key: "dropUser", Value: "gwprobe"}}).Err()
	if err := cl.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	waitFor(t, func() bool {
		ended, _, _ := h.cp.snapshot()
		for _, r := range ended {
			if r == "client_closed" {
				return true
			}
		}
		return false
	})
	if cmd := h.cp.recorded("insert gwtest "); !strings.Contains(cmd, `documents: [{"_id": 1, "status": "open"}`) {
		t.Fatalf("insert: %q", cmd)
	}
	if cmd := h.cp.recorded("find gwtest "); !strings.Contains(cmd, `"filter": {"status": "open"}`) {
		t.Fatalf("find: %q", cmd)
	}
	if h.cp.recorded("getMore gwtest ") == "" {
		t.Fatal("getMore not recorded")
	}
	if cmd := h.cp.recorded("createUser admin "); !strings.Contains(cmd, `"pwd": "***"`) || strings.Contains(cmd, "probe-secret") {
		t.Fatalf("createUser: %q", cmd)
	}
	_, cmds, redacted := h.cp.snapshot()
	if redacted != 1 {
		t.Fatalf("redacted %d", redacted)
	}
	for _, cmd := range cmds {
		if strings.HasPrefix(cmd, "hello") || strings.HasPrefix(cmd, "saslStart") || strings.Contains(cmd, "probe-secret") {
			t.Fatalf("recorded %q", cmd)
		}
	}
}

func TestPoliciesAndTransactions(t *testing.T) {
	h := newHarness(t, cmdpolicy.Rule{ID: "p1", Name: "no drop", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny,
		Match: cmdpolicy.MatchRegex, Patterns: []string{`^drop(Database)?\b`}})
	ctx := t.Context()
	cl := h.driver(t, "PLAIN", testUser, "bdt_good")
	coll := cl.Database("gwtest").Collection("kept")
	if _, err := coll.InsertOne(ctx, bson.D{{Key: "a", Value: 1}}); err != nil {
		t.Fatal(err)
	}
	err := coll.Drop(ctx)
	if err == nil || !strings.Contains(err.Error(), `command refused by the BastionOS policy "no drop"`) {
		t.Fatalf("drop: %v", err)
	}
	if n, err := coll.CountDocuments(ctx, bson.D{}); err != nil || n < 1 {
		t.Fatalf("count after the refusal: %d %v", n, err)
	}
	h.cp.mu.Lock()
	var action string
	for cmd, a := range h.cp.policies {
		if strings.HasPrefix(cmd, `drop gwtest {"drop": "kept"`) {
			action = a
		}
	}
	h.cp.mu.Unlock()
	if action != cmdpolicy.ActionDeny {
		t.Fatalf("policy of the record: %q", action)
	}

	// A transaction one of whose commands was refused is not committed:
	// the gateway sends abortTransaction instead, and says why.
	c := h.raw(t)
	if r := c.do(plain(testUser, "bdt_good")); !isOK(r) || !r.Lookup("done").Boolean() {
		t.Fatalf("sign in: %v", r)
	}
	lsid := bson.D{{Key: "id", Value: bson.Binary{Subtype: 4, Data: []byte("0123456789abcdef")}}}
	txn := func(d bson.D) bson.D {
		return append(d, bson.E{Key: "lsid", Value: lsid}, bson.E{Key: "txnNumber", Value: int64(1)},
			bson.E{Key: "autocommit", Value: false}, bson.E{Key: "$db", Value: "gwtest"})
	}
	if r := c.do(txn(bson.D{{Key: "drop", Value: "kept"}, {Key: "startTransaction", Value: true}})); !strings.Contains(errmsg(r), "no drop") {
		t.Fatalf("refused in a transaction: %v", r)
	}
	if r := c.do(txn(bson.D{{Key: "commitTransaction", Value: int32(1)}})); errmsg(r) != msgTxnAborted {
		t.Fatalf("commit: %v", r)
	}
	if h.cp.recorded("commitTransaction gwtest") == "" {
		t.Fatal("commit not recorded")
	}

	// A command the control plane cannot record is refused.
	h.cp.mu.Lock()
	h.cp.recordDown = true
	h.cp.mu.Unlock()
	if r := c.do(bson.D{{Key: "find", Value: "kept"}, {Key: "$db", Value: "gwtest"}}); errmsg(r) != dbcore.NotRecorded {
		t.Fatalf("not recorded: %v", r)
	}
	// moreToCome: no reply, even for a refusal; the next command is answered.
	// hello is answered by the gateway without being recorded, and replies
	// come in order: its reply is the next one.
	c.send(bson.D{{Key: "find", Value: "kept"}, {Key: "$db", Value: "gwtest"}}, flagMoreToCome)
	if r := c.do(bson.D{{Key: "hello", Value: int32(1)}, {Key: "$db", Value: "admin"}}); !isOK(r) {
		t.Fatalf("hello: %v", r)
	}
	h.cp.mu.Lock()
	h.cp.recordDown = false
	h.cp.mu.Unlock()
	if r := c.do(bson.D{{Key: "ping", Value: int32(1)}, {Key: "$db", Value: "admin"}}); !isOK(r) {
		t.Fatalf("ping: %v", r)
	}
	// Compression and old opcodes end the session.
	if _, err := c.conn.Write(func() []byte {
		b := encodeMsg(99, 0, 0, doc(t, bson.D{{Key: "x", Value: 1}}))
		putHeader(b, 99, 0, opCompressed)
		return b
	}()); err != nil {
		t.Fatal(err)
	}
	if r := c.reply(99); errmsg(r) != msgOpCode || !c.closed() {
		t.Fatalf("compressed: %v", r)
	}
	waitFor(t, func() bool {
		ended, _, _ := h.cp.snapshot()
		for _, r := range ended {
			if r == "protocol_violation" {
				return true
			}
		}
		return false
	})
}

func TestStopWithMonitoringConnection(t *testing.T) {
	h := newHarness(t)
	c := h.raw(t)
	if r := c.do(bson.D{{Key: "hello", Value: int32(1)}, {Key: "$db", Value: "admin"}}); !r.Lookup("isWritablePrimary").Boolean() {
		t.Fatalf("hello: %v", r)
	}
	// A connection that never signs in does not hold the gateway up.
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve still waits for a connection that never signed in")
	}
	if !c.closed() {
		t.Fatal("not closed")
	}
}

func TestTermination(t *testing.T) {
	h := newHarness(t)
	c := h.raw(t)
	if r := c.do(plain(testUser, "bdt_good")); !isOK(r) {
		t.Fatalf("sign in: %v", r)
	}
	h.cp.mu.Lock()
	h.cp.terminate = true
	h.cp.mu.Unlock()
	if !c.closed() {
		t.Fatal("not closed")
	}
	waitFor(t, func() bool {
		ended, _, _ := h.cp.snapshot()
		return ended["conn-1"] == dbcore.ReasonTerminated
	})
}
