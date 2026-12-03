// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func doc(t *testing.T, d bson.D) []byte {
	t.Helper()
	b, err := bson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withSequence is an OP_MSG of body and one document sequence.
func withSequence(t *testing.T, body []byte, id string, docs ...[]byte) []byte {
	t.Helper()
	var sec []byte
	sec = append(sec, id...)
	sec = append(sec, 0)
	for _, d := range docs {
		sec = append(sec, d...)
	}
	size := len(sec) + 4
	out := encodeMsg(7, 0, 0, body)
	out = append(out, 1, byte(size), byte(size>>8), byte(size>>16), byte(size>>24))
	out = append(out, sec...)
	putHeader(out, 7, 0, opMsg)
	return out
}

func TestParseMsg(t *testing.T) {
	body := doc(t, bson.D{{Key: "insert", Value: "orders"}, {Key: "$db", Value: "shop"}})
	b := withSequence(t, body, "documents", doc(t, bson.D{{Key: "_id", Value: int32(1)}}), doc(t, bson.D{{Key: "_id", Value: int32(2)}}))
	h, read, err := readMessage(bytes.NewReader(b), maxMessage)
	if err != nil || h.opCode != opMsg || h.requestID != 7 {
		t.Fatalf("read: %+v %v", h, err)
	}
	m, err := parseMsg(read)
	if err != nil || commandName(m.body) != "insert" || len(m.seqs) != 1 || m.seqs[0].id != "documents" || len(m.seqs[0].docs) != 2 {
		t.Fatalf("parse: %+v %v", m, err)
	}
	if got, _ := render(m); got != `insert shop {"insert": "orders"} documents: [{"_id": 1}, {"_id": 2}]` {
		t.Fatalf("render: %s", got)
	}

	bad := map[string][]byte{
		"no body":       withSequence(t, nil, "documents")[:0],
		"two bodies":    append(encodeMsg(1, 0, 0, body), append([]byte{0}, body...)...),
		"unknown kind":  append(encodeMsg(1, 0, 0, body), 2),
		"unknown flag":  encodeMsg(1, 0, 1<<3, body),
		"bad document":  encodeMsg(1, 0, 0, []byte{5, 0, 0, 0, 1}),
		"short section": append(encodeMsg(1, 0, 0, body), 1, 9, 0, 0, 0),
	}
	for name, b := range bad {
		if len(b) == 0 {
			b = encodeMsg(1, 0, 0, nil)[:headerLen+4]
			putHeader(b, 1, 0, opMsg)
		}
		putHeader(b, 1, 0, opMsg)
		if _, err := parseMsg(b); !errors.Is(err, errProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := readMessage(bytes.NewReader([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), maxMessage); !errors.Is(err, errProtocol) {
		t.Errorf("short length: %v", err)
	}
	big := encodeMsg(1, 0, 0, body)
	if _, _, err := readMessage(bytes.NewReader(big), 20); !errors.Is(err, errTooLarge) {
		t.Errorf("limit: %v", err)
	}
}

func TestParseQueryAndReply(t *testing.T) {
	q := doc(t, bson.D{{Key: "isMaster", Value: int32(1)}})
	var b []byte
	b = append(b, make([]byte, headerLen)...)
	b = append(b, 0, 0, 0, 0)
	b = append(b, "admin.$cmd"...)
	b = append(b, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	b = append(b, q...)
	putHeader(b, 3, 0, opQuery)
	got, err := parseQuery(b)
	if err != nil || got.collection != "admin.$cmd" || commandName(got.doc) != "isMaster" {
		t.Fatalf("query: %+v %v", got, err)
	}
	r := encodeReply(9, 3, q)
	h, _, err := readMessage(bytes.NewReader(r), maxMessage)
	if err != nil || h.opCode != opReply || h.responseTo != 3 || int(h.length) != len(r) {
		t.Fatalf("reply: %+v %v", h, err)
	}
}

func TestRender(t *testing.T) {
	m := func(d bson.D) msg { return msg{body: doc(t, d)} }
	lsid := bson.D{{Key: "id", Value: bson.Binary{Subtype: 4, Data: bytes.Repeat([]byte{1}, 16)}}}
	cases := []struct {
		in       msg
		want     string
		redacted bool
	}{
		{m(bson.D{{Key: "find", Value: "orders"}, {Key: "filter", Value: bson.D{{Key: "status", Value: "open"}}},
			{Key: "lsid", Value: lsid}, {Key: "$db", Value: "shop"}, {Key: "$clusterTime", Value: bson.D{}}}),
			`find shop {"find": "orders", "filter": {"status": "open"}}`, false},
		{m(bson.D{{Key: "createUser", Value: "app"}, {Key: "pwd", Value: "s3cret"}, {Key: "roles", Value: bson.A{"readWrite"}}, {Key: "$db", Value: "admin"}}),
			`createUser admin {"createUser": "app", "pwd": "***", "roles": ["readWrite"]}`, true},
		{m(bson.D{{Key: "updateUser", Value: "app"}, {Key: "pwd", Value: "s3cret"}, {Key: "$db", Value: "admin"}}),
			`updateUser admin {"updateUser": "app", "pwd": "***"}`, true},
		{m(bson.D{{Key: "insert", Value: "c"}, {Key: "documents", Value: bson.A{bson.D{{Key: "pwd", Value: "kept"}, {Key: "s", Value: `a "b": c, d`}}}}, {Key: "$db", Value: "my db"}}),
			`insert "my db" {"insert": "c", "documents": [{"pwd": "kept", "s": "a \"b\": c, d"}]}`, false},
		{m(bson.D{{Key: "ping", Value: int32(1)}}), `ping "" {"ping": 1}`, false},
	}
	for _, c := range cases {
		got, redacted := render(c.in)
		if got != c.want || redacted != c.redacted {
			t.Errorf("%s, want %s", got, c.want)
		}
		it := commandRecord(c.in)
		if it.Source != "mongodb" || it.Command != c.want || it.Redacted != c.redacted {
			t.Errorf("record %+v", it)
		}
	}
	long := commandRecord(m(bson.D{{Key: "insert", Value: strings.Repeat("x", 5000)}}))
	if !long.Truncated || len(long.Command) > 4096 {
		t.Fatalf("long: %d %v", len(long.Command), long.Truncated)
	}
}

func TestParsePlain(t *testing.T) {
	sasl := func(mech, db, payload string) bson.Raw {
		return doc(t, bson.D{{Key: "saslStart", Value: int32(1)}, {Key: "mechanism", Value: mech},
			{Key: "payload", Value: bson.Binary{Data: []byte(payload)}}, {Key: "$db", Value: db}})
	}
	in, msg := parsePlain(sasl("PLAIN", "$external", "\x00bob#app@mongo\x00bdt_x"))
	if msg != "" || in.user != "bob#app@mongo" || in.token != "bdt_x" {
		t.Fatalf("plain: %+v %q", in, msg)
	}
	if in, msg := parsePlain(sasl("PLAIN", "$external", "bob#app@mongo\x00bob#app@mongo\x00bdt_x")); msg != "" || in.token != "bdt_x" {
		t.Fatalf("authzid: %+v %q", in, msg)
	}
	for _, bad := range []bson.Raw{
		sasl("SCRAM-SHA-256", "admin", "n,,n=bob,r=abc"),
		sasl("PLAIN", "admin", "\x00bob\x00x"),
		sasl("PLAIN", "$external", "bob\x00x"),
		sasl("PLAIN", "$external", "other\x00bob\x00x"),
		doc(t, bson.D{{Key: "saslStart", Value: int32(1)}, {Key: "mechanism", Value: "PLAIN"}, {Key: "$db", Value: "$external"}}),
	} {
		if _, msg := parsePlain(bad); msg != msgUsage {
			t.Errorf("%v: %q", bad, msg)
		}
	}
}

func TestPostHello(t *testing.T) {
	server := doc(t, bson.D{{Key: "isWritablePrimary", Value: true}, {Key: "setName", Value: "rs0"},
		{Key: "hosts", Value: bson.A{"a:27017", "b:27017"}}, {Key: "primary", Value: "a:27017"}, {Key: "me", Value: "a:27017"},
		{Key: "topologyVersion", Value: bson.D{}}, {Key: "maxWireVersion", Value: int32(25)},
		{Key: "compression", Value: bson.A{"zstd"}}, {Key: "ok", Value: 1.0}})
	got := bson.Raw(postHello(server, false))
	for _, k := range []string{"setName", "hosts", "primary", "me", "topologyVersion", "compression", "ismaster"} {
		if _, err := got.LookupErr(k); err == nil {
			t.Errorf("%s kept: %v", k, got)
		}
	}
	if v, _ := got.Lookup("maxWireVersion").AsInt64OK(); v != 25 || !got.Lookup("isWritablePrimary").Boolean() {
		t.Fatalf("hello %v", got)
	}
	legacy := bson.Raw(postHello(server, true))
	if !legacy.Lookup("ismaster").Boolean() {
		t.Fatalf("legacy %v", legacy)
	}
	if _, err := legacy.LookupErr("isWritablePrimary"); err == nil {
		t.Fatalf("legacy %v", legacy)
	}
}

func TestTxnKey(t *testing.T) {
	lsid := bson.D{{Key: "id", Value: bson.Binary{Subtype: 4, Data: bytes.Repeat([]byte{2}, 16)}}}
	in := doc(t, bson.D{{Key: "insert", Value: "c"}, {Key: "lsid", Value: lsid}, {Key: "txnNumber", Value: int64(3)}, {Key: "autocommit", Value: false}})
	commit := doc(t, bson.D{{Key: "commitTransaction", Value: int32(1)}, {Key: "lsid", Value: lsid}, {Key: "txnNumber", Value: int64(3)}, {Key: "autocommit", Value: false}})
	other := doc(t, bson.D{{Key: "commitTransaction", Value: int32(1)}, {Key: "lsid", Value: lsid}, {Key: "txnNumber", Value: int64(4)}, {Key: "autocommit", Value: false}})
	retryable := doc(t, bson.D{{Key: "insert", Value: "c"}, {Key: "lsid", Value: lsid}, {Key: "txnNumber", Value: int64(3)}})
	if txnKey(in) == "" || txnKey(in) != txnKey(commit) || txnKey(in) == txnKey(other) || txnKey(retryable) != "" {
		t.Fatal("transaction keys")
	}
}
