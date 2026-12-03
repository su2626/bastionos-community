// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"sync"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Commands on prepared statements.
const (
	comStmtExecute      = 0x17
	comStmtSendLongData = 0x18
	comStmtClose        = 0x19
	comStmtReset        = 0x1a
	// comStmtBulkExecute is MariaDB's execution of a statement for many
	// rows of parameters at once.
	comStmtBulkExecute = 0xfa
)

// maxPrepared is how many prepared statements a connection may hold at
// once through the gateway; others are recorded without their text.
const maxPrepared = 10000

// preparedStmt is a statement the server prepared: its text, how many
// parameters it takes, their types as last bound, and the parameters
// sent apart (COM_STMT_SEND_LONG_DATA) since the last execution.
type preparedStmt struct {
	text   string
	params int
	types  []byte
	long   map[int]int
}

// prepared are a connection's prepared statements by the server's ID.
// The ID is in the server's answer to COM_STMT_PREPARE, which the relay
// of the server's packets hands over.
type prepared struct {
	mu      sync.Mutex
	byID    map[uint32]*preparedStmt
	pending *string // a prepare sent, its answer not read yet
	last    uint32
}

func newPrepared() *prepared { return &prepared{byID: map[uint32]*preparedStmt{}} }

// expect notes that a statement is about to be prepared.
func (p *prepared) expect(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pending = &text
}

func (p *prepared) waiting() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pending != nil
}

// answer reads the first packet of the server's answer to a prepare:
// COM_STMT_PREPARE_OK (12 bytes) or an error.
func (p *prepared) answer(payload []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil {
		return
	}
	text := *p.pending
	p.pending = nil
	if len(payload) != 12 || payload[0] != 0x00 {
		return
	}
	id := binary.LittleEndian.Uint32(payload[1:])
	if _, ok := p.byID[id]; !ok && len(p.byID) >= maxPrepared {
		return
	}
	p.byID[id] = &preparedStmt{text: text, params: int(binary.LittleEndian.Uint16(payload[7:]))}
	p.last = id
}

// get returns statement id (MariaDB's 0xffffffff is the last prepared).
func (p *prepared) get(id uint32) (*preparedStmt, uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == math.MaxUint32 {
		id = p.last
	}
	return p.byID[id], id
}

func (p *prepared) close(id uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.byID, id)
}

// longData notes n bytes sent apart for parameter param of statement id.
func (p *prepared) longData(id uint32, param, n int) {
	st, _ := p.get(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if st == nil {
		return
	}
	if st.long == nil {
		st.long = map[int]int{}
	}
	st.long[param] += n
}

func (p *prepared) reset(id uint32) {
	st, _ := p.get(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if st != nil {
		st.long = nil
	}
}

// relayServer copies the server's packets to the client, reading the
// answers to prepares on the way.
func relayServer(conn net.Conn, server net.Conn, p *prepared) {
	r := bufio.NewReader(server)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		if hdr[3] == 1 && p.waiting() {
			payload := make([]byte, n)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			p.answer(payload)
			if _, err := conn.Write(append(hdr[:], payload...)); err != nil {
				return
			}
			continue
		}
		if _, err := conn.Write(hdr[:]); err != nil {
			return
		}
		if _, err := io.CopyN(conn, r, int64(n)); err != nil {
			return
		}
	}
}

// execution is the record of a COM_STMT_EXECUTE (body after the command
// byte), or of a MariaDB bulk execution.
func (p *prepared) execution(cmd byte, body []byte, values dbcore.ParamValues) dbcore.CommandItem {
	if len(body) < 4 {
		return dbcore.Execution("-- prepared statement, unreadable execution", nil, dbcore.MySQL, values, "")
	}
	st, id := p.get(binary.LittleEndian.Uint32(body))
	text := fmt.Sprintf("-- prepared statement #%d, not prepared through BastionOS", id)
	if st != nil {
		text = st.text
	}
	if cmd == comStmtBulkExecute {
		return dbcore.Execution(text, nil, dbcore.MySQL, values, "a bulk execution (MariaDB), values not recorded")
	}
	if st == nil {
		return dbcore.Execution(text, nil, dbcore.MySQL, values, "unknown")
	}
	p.mu.Lock()
	params, ok := decodeExecute(body[4:], st)
	st.long = nil
	p.mu.Unlock()
	if !ok {
		return dbcore.Execution(text, nil, dbcore.MySQL, values, "not decoded")
	}
	return dbcore.Execution(text, params, dbcore.MySQL, values, "")
}

// large is the record of an execution too large to hold, from its first
// bytes b: the statement, without its values.
func (p *prepared) large(b []byte, n int, values dbcore.ParamValues) dbcore.CommandItem {
	text := "-- prepared statement, unreadable execution"
	if len(b) >= 4 {
		st, id := p.get(binary.LittleEndian.Uint32(b))
		text = fmt.Sprintf("-- prepared statement #%d, not prepared through BastionOS", id)
		if st != nil {
			text = st.text
		}
	}
	return dbcore.Execution(text, nil, dbcore.MySQL, values, fmt.Sprintf("not recorded (an execution over %d bytes)", n))
}

// decodeExecute reads the parameters of an execution of st: flags and
// iteration count, then the NULL bitmap, the types when newly bound, and
// the values in the binary protocol.
func decodeExecute(b []byte, st *preparedStmt) ([]dbcore.Param, bool) {
	if len(b) < 5 {
		return nil, false
	}
	b = b[5:]
	n := st.params
	if n == 0 {
		return nil, true
	}
	nb := (n + 7) / 8
	if len(b) < nb+1 {
		return nil, false
	}
	nulls, bound := b[:nb], b[nb]
	b = b[nb+1:]
	if bound == 1 {
		if len(b) < 2*n {
			return nil, false
		}
		st.types = append([]byte(nil), b[:2*n]...)
		b = b[2*n:]
	}
	if len(st.types) != 2*n {
		return nil, false
	}
	out := make([]dbcore.Param, n)
	for i := range n {
		out[i].Name = "?" + strconv.Itoa(i+1)
		if nulls[i/8]&(1<<(i%8)) != 0 {
			out[i].Null = true
			continue
		}
		if l, ok := st.long[i]; ok {
			out[i].Text = fmt.Sprintf("<sent apart, %d bytes>", l)
			continue
		}
		var ok bool
		if out[i], b, ok = binaryValue(st.types[2*i], st.types[2*i+1]&0x80 != 0, b); !ok {
			return nil, false
		}
		out[i].Name = "?" + strconv.Itoa(i+1)
	}
	return out, true
}

// Column types of the binary protocol.
const (
	typeTiny      = 0x01
	typeShort     = 0x02
	typeLong      = 0x03
	typeFloat     = 0x04
	typeDouble    = 0x05
	typeNull      = 0x06
	typeTimestamp = 0x07
	typeLongLong  = 0x08
	typeInt24     = 0x09
	typeDate      = 0x0a
	typeTime      = 0x0b
	typeDateTime  = 0x0c
	typeYear      = 0x0d
)

// binaryValue reads one value of type t from b.
func binaryValue(t byte, unsigned bool, b []byte) (dbcore.Param, []byte, bool) {
	fixed := func(n int) ([]byte, bool) { return b[:min(n, len(b))], len(b) >= n }
	signed := func(v uint64, bits int) string {
		if unsigned {
			return strconv.FormatUint(v, 10)
		}
		return strconv.FormatInt(int64(v<<(64-bits))>>(64-bits), 10) // #nosec G115 -- sign extension
	}
	switch t {
	case typeNull:
		return dbcore.Param{Null: true}, b, true
	case typeTiny:
		v, ok := fixed(1)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: signed(uint64(v[0]), 8)}, b[1:], true
	case typeShort, typeYear:
		v, ok := fixed(2)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: signed(uint64(binary.LittleEndian.Uint16(v)), 16)}, b[2:], true
	case typeLong, typeInt24:
		v, ok := fixed(4)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: signed(uint64(binary.LittleEndian.Uint32(v)), 32)}, b[4:], true
	case typeLongLong:
		v, ok := fixed(8)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: signed(binary.LittleEndian.Uint64(v), 64)}, b[8:], true
	case typeFloat:
		v, ok := fixed(4)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(v))), 'g', -1, 32)}, b[4:], true
	case typeDouble:
		v, ok := fixed(8)
		if !ok {
			return dbcore.Param{}, nil, false
		}
		return dbcore.Param{Text: strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(v)), 'g', -1, 64)}, b[8:], true
	case typeDate, typeDateTime, typeTimestamp, typeTime:
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return dbcore.Param{}, nil, false
		}
		v := b[1 : 1+int(b[0])]
		return dbcore.Param{Text: "'" + temporal(t, v) + "'"}, b[1+int(b[0]):], true
	}
	// Strings, blobs, decimals, JSON, enums, sets, bits: a length-encoded
	// string.
	l, rest, ok := lenenc(b)
	if !ok || l > uint64(len(rest)) {
		return dbcore.Param{}, nil, false
	}
	return dbcore.Param{Value: rest[:l]}, rest[l:], true
}

// temporal renders a DATE, DATETIME, TIMESTAMP or TIME of the binary
// protocol.
func temporal(t byte, v []byte) string {
	if t == typeTime {
		if len(v) < 8 {
			return "00:00:00"
		}
		sign := ""
		if v[0] == 1 {
			sign = "-"
		}
		h := int(binary.LittleEndian.Uint32(v[1:]))*24 + int(v[5])
		s := fmt.Sprintf("%s%02d:%02d:%02d", sign, h, v[6], v[7])
		if len(v) >= 12 {
			s += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(v[8:]))
		}
		return s
	}
	if len(v) < 4 {
		return "0000-00-00"
	}
	s := fmt.Sprintf("%04d-%02d-%02d", binary.LittleEndian.Uint16(v), v[2], v[3])
	if len(v) >= 7 {
		s += fmt.Sprintf(" %02d:%02d:%02d", v[4], v[5], v[6])
	}
	if len(v) >= 11 {
		s += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(v[7:]))
	}
	return s
}

// lenenc reads a length-encoded integer.
func lenenc(b []byte) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, nil, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:])), b[3:], true
	case 0xfd:
		if len(b) < 4 {
			return 0, nil, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, b[4:], true
	case 0xfe:
		if len(b) < 9 {
			return 0, nil, false
		}
		return binary.LittleEndian.Uint64(b[1:]), b[9:], true
	case 0xfb, 0xff:
		return 0, nil, false
	}
	return uint64(b[0]), b[1:], true
}
