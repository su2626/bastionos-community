// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"encoding/binary"
	"testing"
)

func TestBindParams(t *testing.T) {
	b := []byte("portal\x00stmt\x00")
	b = binary.BigEndian.AppendUint16(b, 2) // formats: text, binary
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 3) // parameters
	b = binary.BigEndian.AppendUint32(b, 2)
	b = append(b, "hi"...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, 0x01)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff) // NULL
	stmt, ps, ok := bindParams(b)
	if !ok || stmt != "stmt" || len(ps) != 3 {
		t.Fatalf("%q %+v %v", stmt, ps, ok)
	}
	if ps[0].Name != "$1" || string(ps[0].Value) != "hi" || ps[0].Binary || !ps[1].Binary || ps[1].Value[0] != 1 || !ps[2].Null {
		t.Fatalf("%+v", ps)
	}
	// Every cut of the message is refused, not misread.
	for n := 0; n < len(b); n++ {
		if _, _, ok := bindParams(b[:n]); ok {
			t.Errorf("cut at %d accepted", n)
		}
	}
}

func TestStatementsFollowTheServer(t *testing.T) {
	p := newStatements()
	// Pipeline 1 succeeds; pipeline 2 redefines "a" and fails; pipeline 3
	// closes "a"; an error in pipeline 4 drops its Parse.
	p.parse("a", "ALTER ROLE r PASSWORD $1")
	p.sync()
	p.parse("a", "SELECT $1")
	p.sync()
	if q, _, masked := p.lookup("a"); q != "SELECT $1" || !masked {
		t.Fatalf("awaited: %q masked %v", q, masked)
	}
	for _, a := range []byte{'1', 'Z', 'E', 'Z'} {
		p.answer(a)
	}
	if q, known, masked := p.lookup("a"); q != "ALTER ROLE r PASSWORD $1" || !known || !masked {
		t.Fatalf("after a refused Parse: %q %v %v", q, known, masked)
	}
	p.close("a")
	p.sync()
	p.answer('3')
	p.answer('Z')
	if _, known, masked := p.lookup("a"); known || !masked {
		t.Fatal("closed statement kept")
	}
	p.parse("", "SELECT 1")
	p.parse("b", "SELECT 2")
	p.sync()
	p.answer('1')
	p.answer('E')
	p.answer('Z')
	if q, known, masked := p.lookup(""); q != "SELECT 1" || !known || masked {
		t.Fatalf("unnamed: %q %v %v", q, known, masked)
	}
	if _, known, _ := p.lookup("b"); known || len(p.pending) != 0 {
		t.Fatalf("a Parse skipped after an error kept: %+v", p.pending)
	}
}
