// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package redis

import (
	"bufio"
	"bytes"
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

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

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
	if token != "bdt_good" || user != "bob#cache@redis" {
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
		if it.Source != "redis" || it.Channel != 1 || it.ID == "" {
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

// client speaks RESP to the gateway.
type client struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func (c *client) send(cmds ...[]string) {
	c.t.Helper()
	var out []byte
	for _, cmd := range cmds {
		args := make([][]byte, len(cmd))
		for i := range cmd {
			args[i] = []byte(cmd[i])
		}
		out = append(out, encodeCommand(args)...)
	}
	if _, err := c.conn.Write(out); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) reply() string {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b bytes.Buffer
	if _, err := copyReply(c.r, &b); err != nil {
		c.t.Fatalf("reply: %v (so far %q)", err, b.String())
	}
	return b.String()
}

func (c *client) do(cmd ...string) string {
	c.t.Helper()
	c.send(cmd)
	return c.reply()
}

// closed reports whether the gateway closed the connection.
func (c *client) closed() bool {
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.r.ReadByte()
	return errors.Is(err, io.EOF)
}

type harness struct {
	cp   *fakeCP
	addr string
}

// newHarness runs a gateway in front of the Redis or Valkey server of
// BASTION_TEST_REDIS_ADDR, whose default user's password is
// BASTION_TEST_REDIS_PASSWORD.
func newHarness(t *testing.T, policies ...cmdpolicy.Rule) *harness {
	t.Helper()
	addr := os.Getenv("BASTION_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_REDIS_ADDR not set")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{ended: map[string]string{}, policies: map[string]string{}, grant: dbcore.Grant{
		OrgID: "org", AssetName: "redis", Address: host, Port: p, Username: "default", CredentialType: "password",
		ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: policies,
	}}
	srv := &Server{CP: cp, Vault: fakeVault{password: os.Getenv("BASTION_TEST_REDIS_PASSWORD")}, TLS: selfSigned(t),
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
	return &harness{cp: cp, addr: ln.Addr().String()}
}

func (h *harness) dial(t *testing.T) *client {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- the test gateway's certificate is self-signed
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &client{t: t, conn: conn, r: bufio.NewReader(conn)}
}

func (h *harness) signedIn(t *testing.T) *client {
	t.Helper()
	c := h.dial(t)
	if got := c.do("AUTH", "bob#cache@redis", "bdt_good"); got != "+OK\r\n" {
		t.Fatalf("auth: %q", got)
	}
	return c
}

func TestSignIn(t *testing.T) {
	h := newHarness(t)

	// Without TLS, the client is told to use it.
	raw, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write([]byte("PING\r\n"))
	b, _ := io.ReadAll(raw)
	_ = raw.Close()
	if !strings.HasPrefix(string(b), "-ERR BastionOS requires an encrypted connection") {
		t.Fatalf("plain: %q", b)
	}

	c := h.dial(t)
	if got := c.do("PING"); got != "-"+msgNoAuth+"\r\n" {
		t.Fatalf("before auth: %q", got)
	}
	if got := c.do("HELLO", "3"); !strings.HasPrefix(got, "-NOAUTH HELLO") {
		t.Fatalf("hello without auth: %q", got)
	}
	if got := c.do("AUTH", "bdt_good"); !strings.HasPrefix(got, "-WRONGPASS Sign in as") {
		t.Fatalf("auth without user: %q", got)
	}
	if got := c.do("AUTH", "bob#cache@redis", "bdt_wrong"); !strings.HasPrefix(got, "-WRONGPASS The connection token") || !c.closed() {
		t.Fatalf("wrong token: %q", got)
	}
	c = h.dial(t)
	if got := c.do("AUTH", "bob#cache@redis", "bdt_denied"); got != "-"+msgDenied+"\r\n" {
		t.Fatalf("denied: %q", got)
	}
	c = h.dial(t)
	if got := c.do("AUTH", "bob", "bdt_good"); got != "-"+msgUsage+"\r\n" {
		t.Fatalf("usage: %q", got)
	}

	// HELLO 3 with AUTH and SETNAME: the server's own answer, a map.
	c = h.dial(t)
	if got := c.do("HELLO", "3", "AUTH", "bob#cache@redis", "bdt_good", "SETNAME", "bob-cli"); !strings.HasPrefix(got, "%") || !strings.Contains(got, "proto") {
		t.Fatalf("hello: %q", got)
	}
	if got := c.do("CLIENT", "GETNAME"); got != "$7\r\nbob-cli\r\n" {
		t.Fatalf("name: %q", got)
	}
	// Inline commands, as telnet sends them.
	if _, err := c.conn.Write([]byte("PING \"a b\"\r\n")); err != nil {
		t.Fatal(err)
	}
	if got := c.reply(); got != "$3\r\na b\r\n" {
		t.Fatalf("inline: %q", got)
	}
	if got := c.do("QUIT"); got != "+OK\r\n" {
		t.Fatalf("quit: %q", got)
	}
	waitFor(t, func() bool { e, _, _ := h.cp.snapshot(); return e["conn-1"] == "client_closed" })

	// The server refuses the account's password.
	h.cp.mu.Lock()
	h.cp.grant.Username = "nobody"
	h.cp.mu.Unlock()
	c = h.dial(t)
	if got := c.do("AUTH", "bob#cache@redis", "bdt_good"); got != "-"+msgServerAuth+"\r\n" {
		t.Fatalf("server auth: %q", got)
	}
	waitFor(t, func() bool { e, _, _ := h.cp.snapshot(); return e["conn-2"] == "server_unreachable" })
}

func TestCommands(t *testing.T) {
	h := newHarness(t, cmdpolicy.Rule{ID: "p1", Name: "no flush", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny,
		Match: cmdpolicy.MatchRegex, Patterns: []string{`^FLUSH(ALL|DB)\b`}})
	c := h.signedIn(t)
	key := "bastionos-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	t.Cleanup(func() {
		cl := h.signedIn(t)
		cl.do("DEL", key, key+"-x", key+"-y")
		cl.do("ACL", "DELUSER", key)
	})

	// Pipelined: each reply in its turn, the refusal among the server's.
	c.send([]string{"SET", key, "a b"}, []string{"flushall"}, []string{"GET", key})
	got := []string{c.reply(), c.reply(), c.reply()}
	if got[0] != "+OK\r\n" || got[1] != `-NOPERM command refused by the BastionOS policy "no flush"`+"\r\n" || got[2] != "$3\r\na b\r\n" {
		t.Fatalf("pipeline: %q", got)
	}

	// A refused command of a transaction aborts it.
	c.send([]string{"MULTI"}, []string{"SET", key + "-x", "1"}, []string{"FLUSHDB"}, []string{"EXEC"}, []string{"EXISTS", key + "-x"})
	got = []string{c.reply(), c.reply(), c.reply(), c.reply(), c.reply()}
	if got[0] != "+OK\r\n" || got[1] != "+QUEUED\r\n" || !strings.HasPrefix(got[2], "-NOPERM") || got[3] != "-"+msgExecAbort+"\r\n" || got[4] != ":0\r\n" {
		t.Fatalf("transaction: %q", got)
	}
	c.send([]string{"MULTI"}, []string{"SET", key + "-y", "1"}, []string{"EXEC"})
	if got = []string{c.reply(), c.reply(), c.reply()}; got[2] != "*1\r\n+OK\r\n" {
		t.Fatalf("clean transaction: %q", got)
	}

	// Secrets are recorded as ***.
	if got := c.do("ACL", "SETUSER", key, "on", ">s3cret", "~*", "+get"); got != "+OK\r\n" {
		t.Fatalf("acl: %q", got)
	}
	// Another sign-in, replication and CLIENT REPLY are the gateway's to refuse.
	for cmd, want := range map[string]string{
		"AUTH " + key + " s3cret": msgChangeUser,
		"HELLO 3 AUTH a b":        msgChangeUser,
		"REPLICAOF host 6379":     msgReplication,
		"PSYNC ? -1":              msgReplication,
		"CLIENT REPLY OFF":        msgClientReply,
		"RESET":                   msgReset,
	} {
		if got := c.do(strings.Fields(cmd)...); got != "-"+want+"\r\n" {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	// A pipeline that ends with a refusal: the commands before it still
	// reach the server.
	c.send([]string{"PING"}, []string{"AUTH", "u", "p"})
	if got := []string{c.reply(), c.reply()}; got[0] != "+PONG\r\n" || got[1] != "-"+msgChangeUser+"\r\n" {
		t.Fatalf("pipeline ending with a refusal: %q", got)
	}
	c.send([]string{"PING"}, []string{"FLUSHALL"})
	if got := []string{c.reply(), c.reply()}; got[0] != "+PONG\r\n" || !strings.HasPrefix(got[1], "-NOPERM") {
		t.Fatalf("pipeline ending with a policy refusal: %q", got)
	}
	if got := c.do("HELLO", "2"); !strings.HasPrefix(got, "*") {
		t.Fatalf("hello 2: %q", got)
	}

	_, commands, redacted := h.cp.snapshot()
	joined := strings.Join(commands, "\n")
	for _, want := range []string{`SET ` + key + ` "a b"`, `FLUSHALL`, `GET ` + key, `FLUSHDB`, `EXEC`, `ACL SETUSER ` + key + ` on *** ~* +get`, `HELLO 2`} {
		if !strings.Contains(joined, want) {
			t.Errorf("not recorded: %s\nin %s", want, joined)
		}
	}
	if strings.Contains(joined, "s3cret") || strings.Contains(joined, "AUTH") || strings.Contains(joined, "REPLICAOF") || redacted != 1 {
		t.Errorf("records: %s (%d redacted)", joined, redacted)
	}
	h.cp.mu.Lock()
	if h.cp.policies["FLUSHALL"] != cmdpolicy.ActionDeny {
		t.Errorf("policy: %v", h.cp.policies)
	}
	h.cp.mu.Unlock()

	// A command that cannot be recorded is refused.
	h.cp.mu.Lock()
	h.cp.recordDown = true
	h.cp.mu.Unlock()
	if got := c.do("DEL", key); got != "-ERR "+dbcore.NotRecorded+"\r\n" {
		t.Fatalf("not recorded: %q", got)
	}
	h.cp.mu.Lock()
	h.cp.recordDown = false
	h.cp.mu.Unlock()
	if got := c.do("EXISTS", key); got != ":1\r\n" {
		t.Fatalf("kept: %q", got)
	}

	// An administrator ends the session.
	h.cp.mu.Lock()
	h.cp.terminate = true
	h.cp.mu.Unlock()
	if !c.closed() {
		t.Fatal("not terminated")
	}
	waitFor(t, func() bool { e, _, _ := h.cp.snapshot(); return e["conn-1"] == dbcore.ReasonTerminated })
}

func TestSubscribe(t *testing.T) {
	h := newHarness(t, cmdpolicy.Rule{ID: "p1", Name: "no keys", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny,
		Match: cmdpolicy.MatchExact, Patterns: []string{"KEYS *"}})
	sub := h.signedIn(t)
	channel := "bastionos-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if got := sub.do("SUBSCRIBE", channel); !strings.Contains(got, channel) {
		t.Fatalf("subscribe: %q", got)
	}
	pub := h.signedIn(t)
	// The publisher's own pipeline still answers in order.
	pub.send([]string{"KEYS", "*"}, []string{"PUBLISH", channel, "hello"})
	if got := pub.reply(); !strings.HasPrefix(got, "-NOPERM") {
		t.Fatalf("keys: %q", got)
	}
	if got := pub.reply(); got != ":1\r\n" {
		t.Fatalf("publish: %q", got)
	}
	if got := sub.reply(); !strings.Contains(got, "message") || !strings.Contains(got, "hello") {
		t.Fatalf("message: %q", got)
	}
	// While subscribed, a refusal comes between whole messages.
	if got := sub.do("KEYS", "*"); !strings.HasPrefix(got, "-NOPERM") {
		t.Fatalf("refused while subscribed: %q", got)
	}
	if got := sub.do("UNSUBSCRIBE"); !strings.Contains(got, "unsubscribe") {
		t.Fatalf("unsubscribe: %q", got)
	}
	if got := sub.do("PING"); got != "+PONG\r\n" {
		t.Fatalf("ping after: %q", got)
	}
}
