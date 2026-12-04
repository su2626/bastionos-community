// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// relay runs fromClient over the client's bytes in and returns what the
// server received, what was recorded, and why the relay stopped.
func relay(t *testing.T, in []byte, recordOK bool) (toServer []byte, recorded []string, reason string, quit bool) {
	t.Helper()
	clientSide, gwClient := net.Pipe()
	gwServer, serverSide := net.Pipe()
	var mu sync.Mutex
	record := func(it CommandItem) bool {
		mu.Lock()
		defer mu.Unlock()
		recorded = append(recorded, it.Command)
		return recordOK
	}
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(serverSide)
		got <- b
	}()
	go func() {
		_, _ = clientSide.Write(in)
		_ = clientSide.Close()
	}()
	var q atomic.Bool
	done := make(chan string, 1)
	go func() { done <- (&Server{}).fromClient(gwClient, gwServer, nil, record, &q, newStatements()) }()
	select {
	case reason = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("fromClient did not return")
	}
	_ = gwServer.Close()
	toServer = <-got
	return toServer, recorded, reason, q.Load()
}

func msg(typ byte, body []byte) []byte {
	return message{typ: typ, body: body}.encode()
}

func TestFunctionCallIsRefusedAndRecorded(t *testing.T) {
	// FunctionCall of OID 2200 with no argument, then a Query.
	f := binary.BigEndian.AppendUint32(nil, 2200)
	f = binary.BigEndian.AppendUint16(f, 0)
	f = binary.BigEndian.AppendUint16(f, 0)
	f = binary.BigEndian.AppendUint16(f, 0)
	query := msg('Q', []byte("SELECT 1\x00"))
	out, recorded, reason, _ := relay(t, append(msg('F', f), query...), true)
	if reason != "client_closed" {
		t.Fatalf("reason %q", reason)
	}
	// The server gets a Query that raises 0A000 in its place, never an 'F'.
	if len(out) == 0 || out[0] != 'Q' {
		t.Fatalf("first message to the server: %q", out)
	}
	n := int(binary.BigEndian.Uint32(out[1:5]))
	first, rest := out[:1+n], out[1+n:]
	if !bytes.Contains(first, []byte("ERRCODE = '0A000'")) || !bytes.Contains(first, []byte("does not relay function calls")) {
		t.Fatalf("refusal sent to the server: %q", first)
	}
	if !bytes.Equal(rest, query) {
		t.Fatalf("after the refusal: %q", rest)
	}
	if len(recorded) != 2 || !strings.Contains(recorded[0], "FunctionCall oid=2200") || recorded[1] != "SELECT 1" {
		t.Fatalf("recorded %q", recorded)
	}
	// Refused whether or not it could be recorded.
	out, _, _, _ = relay(t, msg('F', f), false)
	if len(out) == 0 || out[0] != 'Q' || !bytes.Contains(out, []byte("0A000")) {
		t.Fatalf("unrecorded FunctionCall reached the server: %q", out)
	}
	// A FunctionCall too short to name a function.
	if _, _, reason, _ := relay(t, msg('F', []byte{0, 0}), true); reason != "protocol_violation" {
		t.Fatalf("short FunctionCall: %q", reason)
	}
}

func TestUnknownMessageEndsTheSession(t *testing.T) {
	// 'p' belongs to authentication, which the gateway has finished.
	for _, typ := range []byte{'p', 'Z', 'x', 0, 'T'} {
		in := append(msg('S', nil), msg(typ, []byte("payload"))...)
		in = append(in, msg('Q', []byte("SELECT 1\x00"))...)
		out, recorded, reason, _ := relay(t, in, true)
		if reason != "protocol_violation" {
			t.Errorf("%q: reason %q", typ, reason)
		}
		if !bytes.Equal(out, msg('S', nil)) || len(recorded) != 0 {
			t.Errorf("%q: server got %q, recorded %q", typ, out, recorded)
		}
	}
}

func TestModelledMessagesAreRelayed(t *testing.T) {
	var bind []byte
	bind = append(bind, "\x00s1\x00"...)
	bind = binary.BigEndian.AppendUint16(bind, 0)
	bind = binary.BigEndian.AppendUint16(bind, 1)
	bind = binary.BigEndian.AppendUint32(bind, 2)
	bind = append(bind, "42"...)
	bind = binary.BigEndian.AppendUint16(bind, 0)
	var in []byte
	in = append(in, msg('Q', []byte("SELECT 1\x00"))...)
	in = append(in, msg('P', append([]byte("s1\x00SELECT $1\x00"), 0, 0))...)
	in = append(in, msg('B', bind)...)
	in = append(in, msg('D', []byte("P\x00"))...)
	in = append(in, msg('E', []byte("\x00\x00\x00\x00\x00"))...)
	in = append(in, msg('H', nil)...)
	in = append(in, msg('C', []byte("Ss1\x00"))...)
	in = append(in, msg('S', nil)...)
	in = append(in, msg('X', nil)...)
	out, recorded, reason, quit := relay(t, in, true)
	if reason != "client_closed" || !quit {
		t.Fatalf("reason %q, quit %v", reason, quit)
	}
	if !bytes.Equal(out, in) {
		t.Fatalf("relayed\n%q\nwant\n%q", out, in)
	}
	if len(recorded) != 3 || recorded[0] != "SELECT 1" || recorded[1] != "SELECT $1" || !strings.Contains(recorded[2], "SELECT $1") {
		t.Fatalf("recorded %q", recorded)
	}
}

func TestCopyDataIsCountedNotRecorded(t *testing.T) {
	const secret = "hunter2-row"
	var in []byte
	in = append(in, msg('Q', []byte("COPY t FROM STDIN\x00"))...)
	in = append(in, msg('d', []byte(secret+"\n"))...)
	in = append(in, msg('d', []byte("second\n"))...)
	in = append(in, msg('c', nil)...)
	out, recorded, reason, _ := relay(t, in, true)
	if reason != "client_closed" || !bytes.Equal(out, in) {
		t.Fatalf("reason %q, relayed %q", reason, out)
	}
	if len(recorded) != 2 || !strings.Contains(recorded[1], "COPY data from the client: 19 bytes in 2 messages, completed") {
		t.Fatalf("recorded %q", recorded)
	}
	if strings.Contains(strings.Join(recorded, "\n"), secret) {
		t.Fatalf("COPY rows recorded: %q", recorded)
	}

	// CopyFail is recorded as abandoned, and relayed.
	fail := append(msg('d', []byte("x\n")), msg('f', []byte("oops\x00"))...)
	out, recorded, _, _ = relay(t, fail, true)
	if !bytes.Equal(out, fail) || len(recorded) != 1 || !strings.Contains(recorded[0], "2 bytes in 1 messages, abandoned by the client") {
		t.Fatalf("relayed %q, recorded %q", out, recorded)
	}

	// A COPY whose data cannot be recorded never completes: the server
	// does not get CopyDone and the session ends.
	in = append(msg('d', []byte("x\n")), msg('c', nil)...)
	out, _, reason, _ = relay(t, in, false)
	if reason != "statement_not_recorded" || !bytes.Equal(out, msg('d', []byte("x\n"))) {
		t.Fatalf("reason %q, relayed %q", reason, out)
	}

	// A CopyDone with no data (COPY TO, or an empty COPY) records nothing.
	if _, recorded, _, _ := relay(t, msg('c', nil), true); len(recorded) != 0 {
		t.Fatalf("recorded %q", recorded)
	}
}
