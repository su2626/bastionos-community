// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// executeBody builds a COM_STMT_EXECUTE body (after the command byte).
func executeBody(id uint32, nulls []byte, types []byte, values []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, id)
	b = append(b, 0, 1, 0, 0, 0) // flags, iteration count
	b = append(b, nulls...)
	if types != nil {
		b = append(b, 1)
		b = append(b, types...)
	} else {
		b = append(b, 0)
	}
	return append(b, values...)
}

func TestPreparedExecutions(t *testing.T) {
	p := newPrepared()
	p.expect("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?)")
	ok := []byte{0, 5, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0} // statement 5, 6 parameters
	p.answer(ok)
	types := []byte{typeLong, 0, typeTiny, 0x80, typeDouble, 0, 0xfd, 0, typeDateTime, 0, typeNull, 0}
	var v []byte
	v = binary.LittleEndian.AppendUint32(v, math.MaxUint32) // -1
	v = append(v, 200)                                      // unsigned 200
	v = binary.LittleEndian.AppendUint64(v, math.Float64bits(1.5))
	v = append(v, 4, 'i', 't', '\'', 's')
	v = append(v, 7, 0xea, 0x07, 11, 20, 18, 30, 5) // 2026-11-20 18:30:05
	it := p.execution(comStmtExecute, executeBody(5, []byte{0}, types, v), dbcore.ParamsTruncated)
	want := "INSERT INTO t VALUES (?, ?, ?, ?, ?, ?)\n-- parameters: ?1 = -1, ?2 = 200, ?3 = 1.5, ?4 = 'it''s', ?5 = '2026-11-20 18:30:05', ?6 = NULL"
	if it.Command != want {
		t.Fatalf("%q, want %q", it.Command, want)
	}
	// Types kept from the last binding; a NULL by the bitmap; a value sent
	// apart; MariaDB's "last prepared" ID.
	p.longData(5, 3, 70000)
	v = binary.LittleEndian.AppendUint32(nil, 7)
	v = binary.LittleEndian.AppendUint64(v, math.Float64bits(2))
	v = append(v, 7, 0xea, 0x07, 1, 2, 3, 4, 5)
	it = p.execution(comStmtExecute, executeBody(math.MaxUint32, []byte{0b100010}, nil, v), dbcore.ParamsTruncated)
	if !strings.HasSuffix(it.Command, "?1 = 7, ?2 = NULL, ?3 = 2, ?4 = <sent apart, 70000 bytes>, ?5 = '2026-01-02 03:04:05', ?6 = NULL") {
		t.Fatalf("rebound: %q", it.Command)
	}
	// Unknown, unreadable, bulk, closed.
	if it := p.execution(comStmtExecute, executeBody(9, nil, nil, nil), dbcore.ParamsTruncated); !strings.HasPrefix(it.Command, "-- prepared statement #9, not prepared through BastionOS") {
		t.Errorf("unknown: %q", it.Command)
	}
	if it := p.execution(comStmtExecute, executeBody(5, []byte{0}, nil, []byte{1}), dbcore.ParamsTruncated); !strings.HasSuffix(it.Command, "-- parameters: not decoded") {
		t.Errorf("short: %q", it.Command)
	}
	if it := p.execution(comStmtBulkExecute, executeBody(5, nil, nil, nil), dbcore.ParamsTruncated); !strings.Contains(it.Command, "bulk execution") {
		t.Errorf("bulk: %q", it.Command)
	}
	if it := p.large(binary.LittleEndian.AppendUint32(nil, 5), 1<<24, dbcore.ParamsTruncated); !strings.HasPrefix(it.Command, "INSERT INTO t") || !strings.Contains(it.Command, "not recorded") {
		t.Errorf("large: %q", it.Command)
	}
	p.close(5)
	if st, _ := p.get(5); st != nil {
		t.Error("closed statement kept")
	}
	// An error answering a prepare records nothing.
	p.expect("SELECT nope")
	p.answer([]byte{0xff, 0x28, 0x04})
	if p.waiting() || len(p.byID) != 0 {
		t.Error("an error prepared a statement")
	}
}
