// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package guac

import (
	"errors"
	"io"
	"strings"
	"testing"
)

var lim = Limits{Chars: 8192, Elements: 128}

func TestRoundTrip(t *testing.T) {
	in := New("clipboard", "0", "text/plain", "héllo, wörld;")
	s := in.String()
	if s != "9.clipboard,1.0,10.text/plain,13.héllo, wörld;;" {
		t.Fatalf("encoded %q", s)
	}
	r := NewReader(strings.NewReader(s+"4.sync,3.123;"), lim)
	got, raw, err := r.Read()
	if err != nil || raw != s || got.Opcode != "clipboard" || len(got.Args) != 3 || got.Args[2] != "héllo, wörld;" {
		t.Fatalf("read %+v %q %v", got, raw, err)
	}
	if !r.Buffered() {
		t.Fatal("the second instruction is buffered")
	}
	got, _, err = r.Read()
	if err != nil || got.Opcode != "sync" || got.Args[0] != "123" {
		t.Fatalf("read %+v %v", got, err)
	}
	if _, _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Fatalf("end: %v", err)
	}
	if New("nop").String() != "3.nop;" {
		t.Fatal("no arguments")
	}
}

func TestMalformed(t *testing.T) {
	for _, s := range []string{
		"4.sync,3.12;",                       // length larger than value
		"x.sync;",                            // not a length
		"4.sync:",                            // bad separator
		".sync;",                             // no digits
		"99999999.a;",                        // too long a length
		"4.syn\xffc;",                        // invalid UTF-8
		strings.Repeat("1.a,", 200) + "1.a;", // too many elements
		"9000." + strings.Repeat("a", 9000) + ";",
	} {
		_, _, err := NewReader(strings.NewReader(s), lim).Read()
		if err == nil || (!errors.Is(err, ErrMalformed) && !errors.Is(err, io.ErrUnexpectedEOF)) {
			t.Errorf("%.30q: %v", s, err)
		}
	}
	if _, _, err := NewReader(strings.NewReader("4.sync,3.1"), lim).Read(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("cut: %v", err)
	}
	if _, err := ParseAll("4.sync,1.1;4.sync", lim); !errors.Is(err, ErrMalformed) {
		t.Fatalf("parse all: %v", err)
	}
	all, err := ParseAll("4.sync,1.1;3.nop;", lim)
	if err != nil || len(all) != 2 {
		t.Fatalf("parse all: %v %v", all, err)
	}
}
