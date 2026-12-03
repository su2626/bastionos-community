// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// wsFrame encodes one WebSocket frame; masked frames are the user's.
func wsFrame(op byte, fin, masked bool, payload []byte) []byte {
	var b bytes.Buffer
	first := op
	if fin {
		first |= 0x80
	}
	b.WriteByte(first)
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		b.WriteByte(m | byte(n))
	case n < 1<<16:
		b.WriteByte(m | 126)
		_ = binary.Write(&b, binary.BigEndian, uint16(n))
	default:
		b.WriteByte(m | 127)
		_ = binary.Write(&b, binary.BigEndian, uint64(n))
	}
	if !masked {
		b.Write(payload)
		return b.Bytes()
	}
	key := [4]byte{0x11, 0x22, 0x33, 0x44}
	b.Write(key[:])
	for i, c := range payload {
		b.WriteByte(c ^ key[i%4])
	}
	return b.Bytes()
}

// readFrame reads one frame (unmasking it).
func readFrame(r *bufio.Reader) (op byte, fin bool, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	op, fin = h[0]&0x0f, h[0]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var l uint16
		err = binary.Read(r, binary.BigEndian, &l)
		n = uint64(l)
	case 127:
		err = binary.Read(r, binary.BigEndian, &n)
	}
	if err != nil {
		return
	}
	var key [4]byte
	masked := h[1]&0x80 != 0
	if masked {
		if _, err = io.ReadFull(r, key[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return
}

// wsExec is the API server's side of an exec over WebSocket: for each
// message on stdin it answers a ping, then "out:" and the message on
// stdout, in two fragments.
func wsExec(w http.ResponseWriter, r *http.Request) {
	proto := strings.TrimSpace(strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")[0])
	hj, _ := w.(http.Hijacker)
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\nSec-WebSocket-Protocol: %s\r\n\r\n", proto)
	_ = brw.Flush()
	for {
		op, _, p, err := readFrame(brw.Reader)
		if err != nil || op == 0x8 {
			return
		}
		if len(p) == 0 || p[0] != 0 {
			continue
		}
		var out bytes.Buffer
		out.Write(wsFrame(0x9, true, false, []byte("ping")))
		out.Write(wsFrame(0x2, false, false, []byte("\x01out:")))
		out.Write(wsFrame(0x0, true, false, p[1:]))
		_, _ = conn.Write(out.Bytes())
	}
}

// fakeStream is a recording of a stream.
type fakeStream struct {
	mu         sync.Mutex
	channel    int
	cols, rows int
	command    string
	started    bool
	out        bytes.Buffer
	resizes    []string
	finished   int
	failOutput bool
}

func (f *fakeStream) Size(cols, rows int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cols, f.rows = cols, rows
}

func (f *fakeStream) Start(command string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.command, f.started = command, true
	return nil
}

func (f *fakeStream) Output(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOutput {
		return errors.New("disk full")
	}
	f.out.Write(p)
	return nil
}

func (f *fakeStream) Resize(cols, rows int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resizes = append(f.resizes, fmt.Sprintf("%dx%d", cols, rows))
	return nil
}

func (f *fakeStream) Finish() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished++
}

type fakeRecorder struct {
	mu         sync.Mutex
	streams    []*fakeStream
	down       bool
	failOutput bool
}

func (r *fakeRecorder) Begin(_ context.Context, org, connection string, channel int, kind string) (StreamRecording, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down || org != "org" || connection == "" || kind != "" {
		return nil, errors.New("no data key")
	}
	s := &fakeStream{channel: channel, cols: 80, rows: 24, failOutput: r.failOutput}
	r.streams = append(r.streams, s)
	return s, nil
}

func (r *fakeRecorder) all() []*fakeStream {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*fakeStream(nil), r.streams...)
}

// openExec opens an exec through the gateway with the upgrade header.
func openExec(t *testing.T, h *harness, upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- the test's own gateway
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	path := "/clusters/" + url.PathEscape(testTarget) + "/api/v1/namespaces/prod/pods/web-1/exec?command=sh&stdin=true&tty=true"
	_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: k8s\r\nAuthorization: Bearer bdt_good\r\nConnection: Upgrade\r\n%sContent-Length: 0\r\n\r\n", path, upgrade)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

const wsUpgrade = "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n" +
	"Sec-WebSocket-Protocol: base64.channel.k8s.io, v5.channel.k8s.io, v4.channel.k8s.io\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"

func withRecorder(rec *fakeRecorder) option {
	return func(s *Server, _ map[string]string) { s.Recorder = rec }
}

func TestExecStreamRecorded(t *testing.T) {
	rec := &fakeRecorder{}
	h := newHarness(t, nil, withRecorder(rec))
	conn, br, resp := openExec(t, h, wsUpgrade)
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Protocol") != "v5.channel.k8s.io" {
		t.Fatalf("exec = %d %q", resp.StatusCode, resp.Header.Get("Sec-WebSocket-Protocol"))
	}
	h.api.mu.Lock()
	offered := h.api.protocols[len(h.api.protocols)-1]
	h.api.mu.Unlock()
	if offered != "v5.channel.k8s.io, v4.channel.k8s.io|" {
		t.Fatalf("the API server was offered %q", offered)
	}
	// The terminal's size, in two pieces, then a line typed.
	resize := wsFrame(0x2, true, true, []byte("\x04{\"Width\":120,\"Height\":40}"))
	_, _ = conn.Write(resize[:5])
	_, _ = conn.Write(resize[5:])
	_, _ = conn.Write(wsFrame(0x2, true, true, []byte("\x00id\n")))
	var got []byte
	for len(got) < len("\x01out:id\n") {
		op, _, p, err := readFrame(br)
		if err != nil {
			t.Fatal(err)
		}
		if op != 0x9 {
			got = append(got, p...)
		}
	}
	if string(got) != "\x01out:id\n" {
		t.Fatalf("the user got %q", got)
	}
	_, _ = conn.Write(wsFrame(0x2, true, true, []byte("\x04{\"Width\":100,\"Height\":30}")))
	_, _ = conn.Write(wsFrame(0x2, true, true, []byte("\x00ls\n")))
	for range 3 {
		if _, _, _, err := readFrame(br); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = conn.Write(wsFrame(0x8, true, true, nil))
	_ = conn.Close()
	waitFor(t, func() bool {
		s := rec.all()
		if len(s) != 1 {
			return false
		}
		s[0].mu.Lock()
		defer s[0].mu.Unlock()
		return s[0].finished == 1
	})
	s := rec.all()[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.channel != 1 || s.command != "exec pods/web-1 -n prod -- sh" || s.cols != 120 || s.rows != 40 {
		t.Errorf("recording channel %d command %q size %dx%d", s.channel, s.command, s.cols, s.rows)
	}
	if s.out.String() != "out:id\nout:ls\n" || strings.Join(s.resizes, ",") != "100x30" {
		t.Errorf("recorded %q, resizes %v", s.out.String(), s.resizes)
	}
	if _, cmds := h.cp.snapshot(); len(cmds) != 1 {
		t.Errorf("commands %q", cmds)
	}
}

func TestExecStreamRefused(t *testing.T) {
	rec := &fakeRecorder{}
	h := newHarness(t, nil, withRecorder(rec))
	// SPDY cannot be read as it passes: refused before the cluster.
	before := h.api.count()
	_, _, resp := openExec(t, h, "Upgrade: SPDY/3.1\r\n")
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || message(t, string(b)) != msgStreamProtocol {
		t.Fatalf("SPDY exec = %d %s", resp.StatusCode, b)
	}
	// base64 subprotocols only: the same.
	_, _, resp = openExec(t, h, "Upgrade: websocket\r\nSec-WebSocket-Protocol: base64.channel.k8s.io\r\n")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("base64 exec = %d", resp.StatusCode)
	}
	if h.api.count() != before {
		t.Fatal("the API server got a stream the gateway cannot record")
	}
	// No recording, no stream.
	rec.mu.Lock()
	rec.down = true
	rec.mu.Unlock()
	_, _, resp = openExec(t, h, wsUpgrade)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("exec without a recording = %d", resp.StatusCode)
	}
	if h.api.count() != before {
		t.Fatal("the API server got an unrecorded stream")
	}
}

func TestExecStreamCutWhenRecordingFails(t *testing.T) {
	rec := &fakeRecorder{failOutput: true}
	h := newHarness(t, nil, withRecorder(rec))
	conn, br, resp := openExec(t, h, wsUpgrade)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("exec = %d", resp.StatusCode)
	}
	_, _ = conn.Write(wsFrame(0x2, true, true, []byte("\x00id\n")))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		op, _, p, err := readFrame(br)
		if err != nil {
			break
		}
		if op != 0x9 && bytes.Contains(p, []byte("id")) {
			t.Fatal("the user got output the gateway could not record")
		}
	}
	waitFor(t, func() bool {
		s := rec.all()
		if len(s) != 1 {
			return false
		}
		s[0].mu.Lock()
		defer s[0].mu.Unlock()
		return s[0].finished == 1
	})
}

func TestFrames(t *testing.T) {
	collect := func(out bool, chunks ...[]byte) (string, []string, error) {
		rec := &fakeStream{}
		f := &frames{t: &tap{rec: rec}, out: out, masked: !out}
		var err error
		for _, c := range chunks {
			if err = f.feed(c); err != nil {
				break
			}
		}
		return rec.out.String(), rec.resizes, err
	}
	// Output from the API server, byte by byte, with a ping and a close
	// between messages, a 126-byte length and an empty first fragment.
	long := bytes.Repeat([]byte("x"), 300)
	var stream []byte
	stream = append(stream, wsFrame(0x2, true, false, []byte("\x01hello "))...)
	stream = append(stream, wsFrame(0x9, true, false, []byte("p"))...)
	stream = append(stream, wsFrame(0x2, false, false, nil)...)
	stream = append(stream, wsFrame(0x0, false, false, []byte("\x02err "))...)
	stream = append(stream, wsFrame(0xA, true, false, nil)...)
	stream = append(stream, wsFrame(0x0, true, false, long)...)
	stream = append(stream, wsFrame(0x2, true, false, []byte("\x03{\"status\":\"Success\"}"))...)
	stream = append(stream, wsFrame(0x8, true, false, []byte{3, 232})...)
	var chunks [][]byte
	for i := range stream {
		chunks = append(chunks, stream[i:i+1])
	}
	out, _, err := collect(true, chunks...)
	if err != nil || out != "hello err "+string(long) {
		t.Fatalf("output %q, %v", out, err)
	}
	// What the user sends: only resizes are read, stdin is not recorded.
	user := append(wsFrame(0x2, true, true, []byte("\x00secret")), wsFrame(0x2, true, true, []byte("\x04{\"Width\":90,\"Height\":20}"))...)
	if out, _, err := collect(false, user); err != nil || out != "" {
		t.Fatalf("user direction: %q, %v", out, err)
	}
	for _, c := range []struct {
		name  string
		out   bool
		frame []byte
	}{
		{"compressed", true, append([]byte{0xC2}, wsFrame(0x2, true, false, []byte("\x01a"))[1:]...)},
		{"unmasked from the user", false, wsFrame(0x2, true, false, []byte("\x00a"))},
		{"masked from the server", true, wsFrame(0x2, true, true, []byte("\x01a"))},
		{"continuation first", true, wsFrame(0x0, true, false, []byte("\x01a"))},
		{"reserved opcode", true, wsFrame(0x3, true, false, []byte("\x01a"))},
		{"resize too long", false, wsFrame(0x2, true, true, append([]byte{4}, bytes.Repeat([]byte(" "), 2000)...))},
	} {
		if _, _, err := collect(c.out, c.frame); !errors.Is(err, errFrame) {
			t.Errorf("%s: %v, want errFrame", c.name, err)
		}
	}
}

func TestStreamOffer(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "keep-alive, Upgrade")
	h.Set("Upgrade", "WebSocket")
	h.Add("Sec-WebSocket-Protocol", "base64.channel.k8s.io, v4.channel.k8s.io")
	h.Add("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
	h.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	if !streamOffer(h) || h.Get("Sec-WebSocket-Protocol") != "v4.channel.k8s.io, v5.channel.k8s.io" || h.Get("Sec-WebSocket-Extensions") != "" {
		t.Fatalf("offer %v", h)
	}
	if streamOffer(http.Header{"Connection": {"Upgrade"}, "Upgrade": {"SPDY/3.1"}}) {
		t.Fatal("SPDY accepted")
	}
}
