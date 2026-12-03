// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package mysql serves MySQL and MariaDB clients through the database
// gateway (ADR-0033): the client signs in with a connection token over
// TLS, the gateway signs in to the server with the account's password,
// then relays the session and records its statements.
package mysql

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Capability flags (MySQL client/server protocol).
const (
	capLongPassword     uint32 = 1
	capFoundRows        uint32 = 1 << 1
	capLongFlag         uint32 = 1 << 2
	capConnectWithDB    uint32 = 1 << 3
	capODBC             uint32 = 1 << 6
	capLocalFiles       uint32 = 1 << 7
	capIgnoreSpace      uint32 = 1 << 8
	capProtocol41       uint32 = 1 << 9
	capInteractive      uint32 = 1 << 10
	capSSL              uint32 = 1 << 11
	capIgnoreSIGPIPE    uint32 = 1 << 12
	capTransactions     uint32 = 1 << 13
	capSecureConnection uint32 = 1 << 15
	capMultiStatements  uint32 = 1 << 16
	capMultiResults     uint32 = 1 << 17
	capPSMultiResults   uint32 = 1 << 18
	capPluginAuth       uint32 = 1 << 19
	capConnectAttrs     uint32 = 1 << 20
	capPluginAuthLenenc uint32 = 1 << 21
	capExpiredPasswords uint32 = 1 << 22
	capSessionTrack     uint32 = 1 << 23
	capDeprecateEOF     uint32 = 1 << 24
)

// gatewayCaps are the capabilities the gateway offers clients. Every
// server it supports (MySQL 5.7 and later, MariaDB 10.4 and later) has
// them too, so that the session relayed after sign-in speaks the same
// protocol on both sides. Compression, query attributes and optional
// result set metadata are not offered.
const gatewayCaps = capLongPassword | capFoundRows | capLongFlag | capConnectWithDB | capODBC |
	capLocalFiles | capIgnoreSpace | capProtocol41 | capInteractive | capSSL | capIgnoreSIGPIPE |
	capTransactions | capSecureConnection | capMultiStatements | capMultiResults | capPSMultiResults |
	capPluginAuth | capConnectAttrs | capPluginAuthLenenc | capExpiredPasswords | capSessionTrack |
	capDeprecateEOF

// wireCaps change the encoding of what the server sends; the server must
// have each one the client was given.
const wireCaps = capProtocol41 | capMultiResults | capPSMultiResults | capSessionTrack | capDeprecateEOF | capLongFlag

// Commands of the command phase the gateway looks at.
const (
	comQuit           = 0x01
	comInitDB         = 0x02
	comQuery          = 0x03
	comChangeUser     = 0x11
	comBinlogDump     = 0x12
	comRegisterSlave  = 0x15
	comStmtPrepare    = 0x16
	comBinlogDumpGTID = 0x1e

	// Commands relayed as they are: they read or change no data
	// (PT3-DBWIRE-01).
	comStatistics      = 0x09
	comPing            = 0x0e
	comSetOption       = 0x1b
	comStmtFetch       = 0x1c
	comResetConnection = 0x1f
	// COM_FIELD_LIST: recorded and checked as SHOW COLUMNS.
	comFieldList = 0x04
)

// Authentication plugins.
const (
	pluginNative    = "mysql_native_password"
	pluginCaching   = "caching_sha2_password"
	pluginClearText = "mysql_clear_password"
)

// maxPayload is the largest payload of one packet; a longer one goes on
// in the next packets.
const maxPayload = 0xffffff

var errProtocol = errors.New("mysql protocol violation")

// packet is one protocol packet.
type packet struct {
	seq     byte
	payload []byte
}

// readPacket reads one packet of at most limit bytes of payload.
func readPacket(r io.Reader, limit int) (packet, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return packet{}, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n > limit {
		return packet{}, errProtocol
	}
	p := packet{seq: hdr[3], payload: make([]byte, n)}
	if _, err := io.ReadFull(r, p.payload); err != nil {
		return packet{}, err
	}
	return p, nil
}

// encode is the packet on the wire; payload must fit one packet.
func (p packet) encode() []byte {
	n := len(p.payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), p.seq}, p.payload...) // #nosec G115 -- the 3 bytes of the length, little-endian
}

func writePacket(w io.Writer, seq byte, payload []byte) error {
	_, err := w.Write(packet{seq: seq, payload: payload}.encode())
	return err
}

// errPacket is an ERR packet with a code, an SQLSTATE and a message.
func errPacket(code uint16, state, msg string) []byte {
	b := []byte{0xff}
	b = binary.LittleEndian.AppendUint16(b, code)
	b = append(b, '#')
	b = append(b, state...)
	return append(b, msg...)
}

// errText is the message of an ERR packet.
func errText(p []byte) string {
	if len(p) < 3 || p[0] != 0xff {
		return ""
	}
	p = p[3:]
	if len(p) >= 6 && p[0] == '#' {
		p = p[6:]
	}
	return string(p)
}

// reader walks a payload.
type reader struct {
	b   []byte
	err bool
}

func (r *reader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.err = true
		r.b = nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) byte1() byte {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) uint16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

func (r *reader) uint32() uint32 {
	b := r.bytes(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

// cstring reads a NUL-terminated string; without a NUL it is the rest.
func (r *reader) cstring() string {
	i := bytes.IndexByte(r.b, 0)
	if i < 0 {
		s := string(r.b)
		r.b = nil
		return s
	}
	s := string(r.b[:i])
	r.b = r.b[i+1:]
	return s
}

// lenenc reads a length-encoded integer.
func (r *reader) lenenc() uint64 {
	switch c := r.byte1(); {
	case c < 0xfb:
		return uint64(c)
	case c == 0xfc:
		return uint64(r.uint16())
	case c == 0xfd:
		b := r.bytes(3)
		if b == nil {
			return 0
		}
		return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16
	case c == 0xfe:
		b := r.bytes(8)
		if b == nil {
			return 0
		}
		return binary.LittleEndian.Uint64(b)
	default:
		r.err = true
		return 0
	}
}

// length reads a length-encoded length; one longer than the payload
// fails the next read.
func (r *reader) length() int {
	n := r.lenenc()
	if n > uint64(len(r.b)) {
		r.err = true
		return -1
	}
	return int(n) // #nosec G115 -- at most the payload's length
}

func appendLenenc(b []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(b, byte(n))
	case n < 1<<16:
		return binary.LittleEndian.AppendUint16(append(b, 0xfc), uint16(n))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16)) // #nosec G115 -- 3 bytes, n < 1<<24
	default:
		return binary.LittleEndian.AppendUint64(append(b, 0xfe), n)
	}
}

// greeting is a server's initial handshake (protocol version 10).
type greeting struct {
	version  string
	connID   uint32
	caps     uint32
	charset  byte
	status   uint16
	scramble []byte
	plugin   string
}

func (g greeting) encode() []byte {
	b := []byte{10}
	b = append(b, g.version...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, g.connID)
	b = append(b, g.scramble[:8]...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(g.caps&0xffff))
	b = append(b, g.charset)
	b = binary.LittleEndian.AppendUint16(b, g.status)
	b = binary.LittleEndian.AppendUint16(b, uint16(g.caps>>16))
	b = append(b, byte(len(g.scramble)+1)) // #nosec G115 -- a scramble of 20 bytes
	b = append(b, make([]byte, 10)...)
	b = append(b, g.scramble[8:]...)
	b = append(b, 0)
	b = append(b, g.plugin...)
	return append(b, 0)
}

// parseGreeting reads a server's initial handshake.
func parseGreeting(p []byte) (greeting, error) {
	r := reader{b: p}
	if r.byte1() != 10 {
		return greeting{}, errProtocol
	}
	var g greeting
	g.version = r.cstring()
	g.connID = r.uint32()
	part1 := r.bytes(8)
	r.byte1()
	g.caps = uint32(r.uint16())
	g.charset = r.byte1()
	g.status = r.uint16()
	g.caps |= uint32(r.uint16()) << 16
	authLen := int(r.byte1())
	r.bytes(10)
	if r.err || g.caps&capProtocol41 == 0 || g.caps&capSecureConnection == 0 {
		return greeting{}, errProtocol
	}
	n := max(13, authLen-8)
	part2 := r.bytes(n)
	if r.err {
		return greeting{}, errProtocol
	}
	g.scramble = append(append([]byte(nil), part1...), bytes.TrimRight(part2, "\x00")...)
	if g.caps&capPluginAuth != 0 {
		g.plugin = r.cstring()
	}
	if g.plugin == "" {
		g.plugin = pluginNative
	}
	return g, nil
}

// response is a client's handshake response (protocol 4.1).
type response struct {
	caps       uint32
	maxPacket  uint32
	charset    byte
	user       string
	auth       []byte
	database   string
	plugin     string
	attrs      []byte // the connection attributes, encoded, without their length
	sslRequest bool   // only the first 32 bytes: the client asks for TLS
}

// parseResponse reads a client's handshake response or SSL request.
func parseResponse(p []byte) (response, error) {
	r := reader{b: p}
	var c response
	c.caps = r.uint32()
	c.maxPacket = r.uint32()
	c.charset = r.byte1()
	r.bytes(23)
	if r.err || c.caps&capProtocol41 == 0 {
		return response{}, errProtocol
	}
	if len(r.b) == 0 && c.caps&capSSL != 0 {
		c.sslRequest = true
		return c, nil
	}
	c.user = r.cstring()
	switch {
	case c.caps&capPluginAuthLenenc != 0:
		c.auth = r.bytes(r.length())
	case c.caps&capSecureConnection != 0:
		c.auth = r.bytes(int(r.byte1()))
	default:
		c.auth = []byte(r.cstring())
	}
	if c.caps&capConnectWithDB != 0 {
		c.database = r.cstring()
	}
	if c.caps&capPluginAuth != 0 {
		c.plugin = r.cstring()
	}
	if c.caps&capConnectAttrs != 0 && len(r.b) > 0 {
		c.attrs = r.bytes(r.length())
	}
	if r.err {
		return response{}, errProtocol
	}
	c.auth = append([]byte(nil), c.auth...)
	c.attrs = append([]byte(nil), c.attrs...)
	return c, nil
}

// encode is the response to send, or its first 32 bytes for an SSL
// request.
func (c response) encode() []byte {
	b := binary.LittleEndian.AppendUint32(nil, c.caps)
	b = binary.LittleEndian.AppendUint32(b, c.maxPacket)
	b = append(b, c.charset)
	b = append(b, make([]byte, 23)...)
	if c.sslRequest {
		return b
	}
	b = append(b, c.user...)
	b = append(b, 0)
	if c.caps&capPluginAuthLenenc != 0 {
		b = appendLenenc(b, uint64(len(c.auth)))
	} else {
		b = append(b, byte(len(c.auth))) // #nosec G115 -- scrambles of 20 or 32 bytes
	}
	b = append(b, c.auth...)
	if c.caps&capConnectWithDB != 0 {
		b = append(b, c.database...)
		b = append(b, 0)
	}
	if c.caps&capPluginAuth != 0 {
		b = append(b, c.plugin...)
		b = append(b, 0)
	}
	if c.caps&capConnectAttrs != 0 {
		b = appendLenenc(b, uint64(len(c.attrs)))
		b = append(b, c.attrs...)
	}
	return b
}
