// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package recording

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func meta(conn string) Meta {
	return Meta{Org: "org-1", Connection: conn, Channel: 1, KeyCiphertext: "vault:v1:abc", KeyContext: "b3JnLTE=",
		Started: time.Date(2026, 11, 18, 1, 0, 0, 0, time.UTC)}
}

// record writes a recording of a few events with a clock advancing by
// 500 ms per event.
func record(t *testing.T, k []byte, m Meta, outputs ...string) []byte {
	t.Helper()
	clock := time.Date(2026, 11, 18, 1, 0, 0, 0, time.UTC)
	now := func() time.Time { c := clock; clock = clock.Add(500 * time.Millisecond); return c }
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k, m, Header{Width: 80, Height: 24, Command: "bash"}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outputs {
		if err := w.Output([]byte(o)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func open(obj, k []byte) (Meta, string, error) {
	s, err := Parse(bytes.NewReader(obj))
	if err != nil {
		return Meta{}, "", err
	}
	r, err := s.Open(k)
	if err != nil {
		return s.Meta, "", err
	}
	b, err := io.ReadAll(r)
	return s.Meta, string(b), err
}

func TestRoundTrip(t *testing.T) {
	k := key(t)
	big := strings.Repeat("x", 200<<10) // several segments
	obj := record(t, k, meta("c1"), "hello\r\n", big, "bye")
	if bytes.Contains(obj, []byte("hello")) || bytes.Contains(obj, []byte("xxxxxxxx")) {
		t.Fatal("plaintext in the object")
	}
	m, text, err := open(obj, k)
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != Format || m.Connection != "c1" || m.KeyCiphertext != "vault:v1:abc" {
		t.Fatalf("meta %+v", m)
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(nil, 1<<20)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	var h Header
	if err := json.Unmarshal([]byte(lines[0]), &h); err != nil || h.Version != 2 || h.Width != 80 || h.Height != 24 ||
		h.Timestamp != m.Started.Unix() || h.Command != "bash" {
		t.Fatalf("header %s", lines[0])
	}
	if lines[1] != `[0.5,"o","hello\r\n"]` || lines[4] != `[2,"r","120x40"]` {
		t.Fatalf("events %s / %s", lines[1], lines[4])
	}
	var ev []any
	if err := json.Unmarshal([]byte(lines[2]), &ev); err != nil || ev[2] != big {
		t.Fatal("large output")
	}
}

func TestSplitCharactersAreRecordedWhole(t *testing.T) {
	k := key(t)
	euro := "€" // 3 bytes
	obj := record(t, k, meta("c1"), "a"+euro[:1], euro[1:2], euro[2:]+"b", "\xff", "é"[:1])
	_, text, err := open(obj, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"o","a"`, `"o","€b"`, `"o","�"`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in %s", want, text)
		}
	}
	// The dangling start of a character is flushed at the end.
	if strings.Count(text, `"o","�"`) != 2 {
		t.Errorf("trailing byte lost: %s", text)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	k := key(t)
	obj := record(t, k, meta("c1"), "hello", strings.Repeat("y", 100<<10))
	other := record(t, k, meta("c2"), "other")

	if _, _, err := open(obj, key(t)); err == nil {
		t.Error("wrong key accepted")
	}
	// A flipped byte in the ciphertext.
	flipped := bytes.Clone(obj)
	flipped[len(flipped)-40] ^= 1
	if _, _, err := open(flipped, k); err == nil {
		t.Error("altered ciphertext accepted")
	}
	// Truncated at a segment boundary or anywhere else.
	for _, cut := range []int{len(obj) - 1, len(obj) - 20, len(obj) / 2} {
		if _, _, err := open(obj[:cut], k); err == nil {
			t.Errorf("truncated to %d accepted", cut)
		}
	}
	// Metadata changed in place (same length).
	altered := bytes.Replace(bytes.Clone(obj), []byte(`"c1"`), []byte(`"c9"`), 1)
	if _, _, err := open(altered, k); err == nil {
		t.Error("altered metadata accepted")
	}
	// Another recording's ciphertext under this recording's metadata.
	sOther, err := Parse(bytes.NewReader(other))
	if err != nil {
		t.Fatal(err)
	}
	head := len(magic) + 4 + len(sOther.raw)
	sObj, err := Parse(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	swapped := append(bytes.Clone(obj[:len(magic)+4+len(sObj.raw)]), other[head:]...)
	if _, _, err := open(swapped, k); err == nil {
		t.Error("swapped ciphertext accepted")
	}
}

func TestParseRefusesOtherObjects(t *testing.T) {
	for _, obj := range [][]byte{nil, []byte("BOSREC1\n"), []byte("hello world, not a recording"),
		append([]byte("BOSREC1\n\xff\xff\xff\xff"), make([]byte, 16)...),
		append([]byte("BOSREC1\n\x00\x00\x00\x02"), []byte("{}")...)} {
		if _, err := Parse(bytes.NewReader(obj)); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v", obj, err)
		}
	}
	if _, err := NewWriter(io.Discard, make([]byte, 16), meta("c"), Header{}, nil); err == nil {
		t.Error("short key accepted")
	}
}
