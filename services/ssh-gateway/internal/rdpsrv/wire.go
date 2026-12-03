// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package rdpsrv is the server side of RDP that native clients (mstsc,
// FreeRDP, Remmina) connect to (ADR-0109): the X.224 negotiation (TLS
// only), the MCS and GCC connection, the Client Info PDU, licensing, the
// capability exchange and finalization, then fast-path bitmap and pointer
// updates out and keyboard and mouse input in ([MS-RDPBCGR]).
//
// It draws nothing itself and opens no channel: what the screen shows is
// given to it as an image, and what the user types is returned as events.
// Static virtual channels the client asks for are joined, and whatever the
// client sends on them is dropped: the server never starts the channels'
// protocols, so no drive, printer, audio or clipboard is redirected.
package rdpsrv

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Limits.
const (
	maxPDU = 1 << 16 // a TPKT's length field
)

var (
	// ErrProtocol is an unreadable or unexpected PDU from the client.
	ErrProtocol = errors.New("rdp: protocol error")
	// ErrNoTLS is returned when the client offers only standard RDP security.
	ErrNoTLS = errors.New("rdp: the client does not offer TLS")
)

func protoErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// frame is one PDU read from the client: a TPKT (slow path, X.224 inside)
// or a fast-path input PDU.
type frame struct {
	fast   bool
	header byte   // fast path: the first byte
	body   []byte // TPKT: after its 4 bytes; fast path: after the length
}

// readFrame reads one PDU.
func readFrame(r *bufio.Reader) (frame, error) {
	b0, err := r.ReadByte()
	if err != nil {
		return frame{}, err
	}
	if b0 == 0x03 { // TPKT version 3
		var h [3]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return frame{}, unexpected(err)
		}
		n := int(binary.BigEndian.Uint16(h[1:]))
		if n < 7 || n > maxPDU {
			return frame{}, protoErr("TPKT length %d", n)
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return frame{}, unexpected(err)
		}
		return frame{body: body}, nil
	}
	if b0&0x03 != 0 { // FASTPATH_INPUT_ACTION_FASTPATH
		return frame{}, protoErr("PDU header 0x%02x", b0)
	}
	l1, err := r.ReadByte()
	if err != nil {
		return frame{}, unexpected(err)
	}
	n, hdr := int(l1), 2
	if l1&0x80 != 0 {
		l2, err := r.ReadByte()
		if err != nil {
			return frame{}, unexpected(err)
		}
		n, hdr = int(l1&0x7f)<<8|int(l2), 3
	}
	if n < hdr || n > maxPDU {
		return frame{}, protoErr("fast-path length %d", n)
	}
	body := make([]byte, n-hdr)
	if _, err := io.ReadFull(r, body); err != nil {
		return frame{}, unexpected(err)
	}
	return frame{fast: true, header: b0, body: body}, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// tpkt frames an X.224 Data TPDU carrying payload.
func tpktData(payload []byte) []byte {
	out := make([]byte, 0, 7+len(payload))
	n := 7 + len(payload)
	out = append(out, 0x03, 0x00, b8(n>>8), b8(n), 0x02, 0xf0, 0x80)
	return append(out, payload...)
}

// x224Data strips the X.224 Data TPDU header of a TPKT's body.
func x224Data(body []byte) ([]byte, error) {
	if len(body) < 3 || body[0] != 0x02 || body[1] != 0xf0 {
		return nil, protoErr("not an X.224 Data TPDU")
	}
	return body[3:], nil
}

// buf is a little-endian reader of a PDU that remembers the first
// overrun: callers check err once.
type buf struct {
	b   []byte
	err error
}

func (r *buf) need(n int) bool {
	if r.err != nil {
		return false
	}
	if n < 0 || len(r.b) < n {
		r.err = protoErr("short PDU")
		r.b = nil
		return false
	}
	return true
}

func (r *buf) u8() uint8 {
	if !r.need(1) {
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *buf) u16() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.LittleEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}

func (r *buf) u16be() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}

func (r *buf) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *buf) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *buf) skip(n int) { r.bytes(n) }

// perLength reads a PER length determinant (X.691 10.9, one or two bytes).
func (r *buf) perLength() int {
	b := r.u8()
	if b&0x80 == 0 {
		return int(b)
	}
	return int(b&0x7f)<<8 | int(r.u8())
}

// berLength reads a BER length.
func (r *buf) berLength() int {
	b := r.u8()
	if b&0x80 == 0 {
		return int(b)
	}
	n := int(b & 0x7f)
	if n == 0 || n > 2 {
		r.err = protoErr("BER length of %d bytes", n)
		return 0
	}
	v := 0
	for range n {
		v = v<<8 | int(r.u8())
	}
	return v
}

// w is a little-endian writer.
type w struct{ b []byte }

func (o *w) u8(v uint8)      { o.b = append(o.b, v) }
func (o *w) u16(v uint16)    { o.b = binary.LittleEndian.AppendUint16(o.b, v) }
func (o *w) u16be(v uint16)  { o.b = binary.BigEndian.AppendUint16(o.b, v) }
func (o *w) u32(v uint32)    { o.b = binary.LittleEndian.AppendUint32(o.b, v) }
func (o *w) raw(p ...byte)   { o.b = append(o.b, p...) }
func (o *w) zeros(n int)     { o.b = append(o.b, make([]byte, n)...) }
func (o *w) bytes(p []byte)  { o.b = append(o.b, p...) }
func (o *w) perLength(n int) { o.b = appendPERLength(o.b, n) }

// n16 and n8 write an int that the caller bounded (a size within the PDU
// limits, a coordinate within the screen, a count of at most 31 channels).
func (o *w) n16(v int) { o.u16(uint16(v)) } //nolint:gosec // bounded by the caller
func (o *w) n8(v int)  { o.u8(b8(v)) }

// b8 is the low byte of n.
func b8(n int) byte { return byte(n) } //nolint:gosec // the low byte, on purpose

func appendPERLength(b []byte, n int) []byte {
	if n < 0x80 {
		return append(b, b8(n))
	}
	return append(b, b8(0x80|n>>8), b8(n))
}

// appendBERLength writes a BER length, in the long form from 0x80.
func appendBERLength(b []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(b, b8(n))
	case n < 0x100:
		return append(b, 0x81, b8(n))
	default:
		return append(b, 0x82, b8(n>>8), b8(n))
	}
}

// berTLV writes tag, length and value.
func berTLV(tag []byte, value []byte) []byte {
	out := append([]byte{}, tag...)
	out = appendBERLength(out, len(value))
	return append(out, value...)
}

func berInt(v int) []byte {
	switch {
	case v < 0x80:
		return []byte{0x02, 0x01, b8(v)}
	case v < 0x8000:
		return []byte{0x02, 0x02, b8(v >> 8), b8(v)}
	default:
		return []byte{0x02, 0x03, b8(v >> 16), b8(v >> 8), b8(v)}
	}
}
