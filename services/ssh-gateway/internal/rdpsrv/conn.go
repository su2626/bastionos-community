// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rdpsrv

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// MCS channels of the server: the I/O channel, the static virtual channels
// from staticBase on, and the user's own channel after the last of them. It
// never shares an ID with one: mstsc asks for four static channels or more,
// and joins the same channel without end when two have one ID.
const (
	mcsBase      = 1001
	ioChannel    = 1003
	staticBase   = 1004
	userChannel  = staticBase + maxChannels
	serverSource = 0x03ea // pduSource of what the server sends
	shareID      = 0x000103ea
)

// X.224 negotiation (MS-RDPBCGR 2.2.1.1, 2.2.1.2).
const (
	protocolSSL         = 0x1
	typeNegReq          = 0x01
	typeNegRsp          = 0x02
	typeNegFailure      = 0x03
	sslRequiredByServer = 0x1
)

// Client data blocks (2.2.1.3).
const (
	csCore     = 0xc001
	csSecurity = 0xc002
	csNet      = 0xc003
)

// Security header flags (2.2.8.1.1.2.1).
const (
	secInfoPkt    = 0x0040
	secLicensePkt = 0x0080
)

// Color depths the client can take (2.2.1.3.2).
const (
	support24bpp      = 0x0001
	support16bpp      = 0x0002
	support32bpp      = 0x0008
	want32bppSession  = 0x0002
	infoUnicode       = 0x00000010
	maxChannels       = 31
	defaultDesktopW   = 1024
	defaultDesktopH   = 768
	minDesktop        = 200
	maxDesktop        = 8192
	clientInfoMaxText = 512
)

// ClientInfo is what the client said of itself before the session.
type ClientInfo struct {
	// Width and Height are the desktop size the client asked for, Bpp the
	// colour depth of the session.
	Width, Height, Bpp int
	// KeyboardLayout is the client's keyboard layout (a Windows input
	// locale identifier, 0x040c for French).
	KeyboardLayout uint32
	ClientName     string
	ClientBuild    uint32
	// Domain, User and Password are those of the Client Info PDU.
	Domain, User, Password string
	// Channels are the names of the static virtual channels the client
	// asked for; only those the gateway speaks (ADR-0135) are used.
	Channels []string
}

// Conn is one native client, from the Client Info PDU on.
type Conn struct {
	raw  net.Conn
	tc   *tls.Conn
	r    *bufio.Reader
	Info ClientInfo

	requested uint32 // protocols the client asked for
	channels  []uint16

	wmu sync.Mutex // writes

	// Activation state, guarded by mu.
	mu     sync.Mutex
	width  int
	height int
	active bool // finalization done: updates may be sent
	caps   clientCaps

	pendingEvents []Event // read, not returned yet (ReadEvent only)
	// partial are the messages of static channels being put together
	// (ReadEvent only).
	partial map[string][]byte
}

type clientCaps struct {
	fastPathOutput bool
	desktopResize  bool
	colorPointer   bool
	pointerCache   int
	largePointer   bool
}

// Accept negotiates with a client on c up to its Client Info PDU: X.224
// (TLS only), the TLS handshake with config, the MCS connection and the
// channel joins. The caller owns c; ctx bounds the whole of it.
func Accept(ctx context.Context, c net.Conn, config *tls.Config) (*Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	defer func() { _ = c.SetDeadline(time.Time{}) }()

	r := bufio.NewReader(c)
	f, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	requested, err := connectionRequest(f)
	if err != nil {
		return nil, err
	}
	if requested&protocolSSL == 0 {
		// Standard RDP security has no certificate and weak keys.
		_, _ = c.Write(negotiation(typeNegFailure, sslRequiredByServer))
		return nil, ErrNoTLS
	}
	if _, err := c.Write(negotiation(typeNegRsp, protocolSSL)); err != nil {
		return nil, err
	}
	if r.Buffered() > 0 {
		return nil, protoErr("data before the TLS handshake")
	}
	tc := tls.Server(c, config)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("rdp: tls: %w", err)
	}
	cn := &Conn{raw: c, tc: tc, r: bufio.NewReaderSize(tc, 32<<10), requested: requested}
	if err := cn.connect(); err != nil {
		return nil, err
	}
	return cn, nil
}

// connectionRequest reads the X.224 Connection Request and returns the
// protocols the client asked for.
func connectionRequest(f frame) (uint32, error) {
	if f.fast || len(f.body) < 7 || f.body[1]&0xf0 != 0xe0 {
		return 0, protoErr("not an X.224 Connection Request")
	}
	v := f.body[7:]
	// A cookie or routing token ends with CR LF.
	if len(v) > 0 && v[0] != typeNegReq {
		i := bytes.Index(v, []byte("\r\n"))
		if i < 0 {
			return 0, protoErr("unterminated cookie")
		}
		v = v[i+2:]
	}
	if len(v) < 8 || v[0] != typeNegReq {
		return 0, nil // no RDP_NEG_REQ: standard RDP security only
	}
	return binary.LittleEndian.Uint32(v[4:8]), nil
}

// negotiation is the X.224 Connection Confirm with an RDP_NEG_RSP or
// RDP_NEG_FAILURE.
func negotiation(typ byte, value uint32) []byte {
	b := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, typ, 0x00, 0x08, 0x00, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[15:], value)
	return b
}

// connect runs the MCS connection: Connect Initial and Response, Erect
// Domain, Attach User, Channel Joins, then reads the Client Info PDU.
func (c *Conn) connect() error {
	f, err := readFrame(c.r)
	if err != nil {
		return err
	}
	if f.fast {
		return protoErr("fast path before the connection")
	}
	data, err := x224Data(f.body)
	if err != nil {
		return err
	}
	if err := c.connectInitial(data); err != nil {
		return err
	}
	if err := c.write(tpktData(c.connectResponse())); err != nil {
		return err
	}
	joined := map[uint16]bool{}
	for {
		f, err := readFrame(c.r)
		if err != nil {
			return err
		}
		if f.fast {
			return protoErr("fast path before the Client Info PDU")
		}
		data, err := x224Data(f.body)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return protoErr("empty MCS PDU")
		}
		switch data[0] >> 2 {
		case 1: // erectDomainRequest
		case 10: // attachUserRequest
			if err := c.write(tpktData([]byte{0x2e, 0x00, byte((userChannel - mcsBase) >> 8), byte(userChannel - mcsBase)})); err != nil {
				return err
			}
		case 14: // channelJoinRequest
			r := buf{b: data[1:]}
			r.u16be() // initiator
			ch := r.u16be()
			if r.err != nil {
				return r.err
			}
			if ch != userChannel && ch != ioChannel && !c.static(ch) {
				return protoErr("join of unknown channel %d", ch)
			}
			joined[ch] = true
			o := w{}
			o.raw(0x3e, 0x00)
			o.u16be(userChannel - mcsBase)
			o.u16be(ch)
			o.u16be(ch)
			if err := c.write(tpktData(o.b)); err != nil {
				return err
			}
		case 25: // sendDataRequest
			ch, payload, err := sendData(data)
			if err != nil {
				return err
			}
			if ch != ioChannel {
				continue // a virtual channel: nothing is read there
			}
			return c.clientInfo(payload)
		case 8: // disconnectProviderUltimatum
			return protoErr("client disconnected")
		default:
			return protoErr("MCS PDU %d before the Client Info PDU", data[0]>>2)
		}
	}
}

func (c *Conn) static(ch uint16) bool {
	for _, s := range c.channels {
		if s == ch {
			return true
		}
	}
	return false
}

// connectInitial reads the MCS Connect Initial and its GCC Conference
// Create Request (T.125, T.124, 2.2.1.3).
func (c *Conn) connectInitial(data []byte) error {
	r := buf{b: data}
	if r.u8() != 0x7f || r.u8() != 0x65 {
		return protoErr("not an MCS Connect Initial")
	}
	r.berLength()
	// callingDomainSelector, calledDomainSelector, upwardFlag,
	// targetParameters, minimumParameters, maximumParameters.
	for range 6 {
		r.u8()
		r.skip(r.berLength())
	}
	if r.u8() != 0x04 {
		return protoErr("no MCS user data")
	}
	ud := r.bytes(r.berLength())
	if r.err != nil {
		return r.err
	}
	i := bytes.Index(ud, []byte("Duca"))
	if i < 0 {
		return protoErr("no GCC client data")
	}
	g := buf{b: ud[i+4:]}
	n := g.perLength()
	if g.err != nil {
		return g.err
	}
	blocks := g.b
	if n < len(blocks) {
		blocks = blocks[:n]
	}
	info := ClientInfo{Width: defaultDesktopW, Height: defaultDesktopH, Bpp: 16}
	var core bool
	for len(blocks) >= 4 {
		typ := binary.LittleEndian.Uint16(blocks)
		l := int(binary.LittleEndian.Uint16(blocks[2:]))
		if l < 4 || l > len(blocks) {
			return protoErr("client data block of length %d", l)
		}
		b := blocks[4:l]
		blocks = blocks[l:]
		switch typ {
		case csCore:
			core = true
			if err := info.core(b); err != nil {
				return err
			}
		case csNet:
			r := buf{b: b}
			count := int(r.u32())
			if count > maxChannels {
				return protoErr("%d static channels", count)
			}
			for k := range count {
				name := r.bytes(8)
				r.u32() // options
				if r.err != nil {
					return r.err
				}
				info.Channels = append(info.Channels, strings.TrimRight(string(name), "\x00"))
				c.channels = append(c.channels, uint16(staticBase+k))
			}
		}
	}
	if !core {
		return protoErr("no client core data")
	}
	c.Info = info
	return nil
}

// core reads the Client Core Data (2.2.1.3.2).
func (info *ClientInfo) core(b []byte) error {
	r := buf{b: b}
	r.u32() // version
	width, height := int(r.u16()), int(r.u16())
	r.u16() // colorDepth
	r.u16() // SASSequence
	info.KeyboardLayout = r.u32()
	info.ClientBuild = r.u32()
	info.ClientName = utf16z(r.bytes(32))
	if r.err != nil {
		return r.err
	}
	info.Width = min(max(width, minDesktop), maxDesktop)
	info.Height = min(max(height, minDesktop), maxDesktop)
	// keyboardType, keyboardSubType, keyboardFunctionKey, imeFileName,
	// postBeta2ColorDepth, clientProductId, serialNumber: then the optional
	// fields.
	r.skip(4 + 4 + 4 + 64 + 2 + 2 + 4)
	high := r.u16()
	supported := r.u16()
	early := r.u16()
	if r.err != nil {
		return nil // an old client: 16 bits per pixel
	}
	switch {
	case supported&support32bpp != 0 && (early&want32bppSession != 0 || high == 24):
		info.Bpp = 32
	case supported&support24bpp != 0 && high == 24:
		info.Bpp = 24
	default:
		info.Bpp = 16
	}
	return nil
}

// connectResponse is the MCS Connect Response with the GCC Conference
// Create Response: server core, security (none: TLS) and network data.
func (c *Conn) connectResponse() []byte {
	ud := w{}
	ud.u16(0x0c01) // SC_CORE
	ud.u16(16)
	ud.u32(0x00080004) // RDP 5 and later
	ud.u32(c.requested)
	ud.u32(0)      // earlyCapabilityFlags
	ud.u16(0x0c02) // SC_SECURITY
	ud.u16(12)
	ud.u32(0) // ENCRYPTION_METHOD_NONE
	ud.u32(0) // ENCRYPTION_LEVEL_NONE
	n := len(c.channels)
	pad := n % 2
	ud.u16(0x0c03) // SC_NET
	ud.n16(8 + 2*n + 2*pad)
	ud.u16(ioChannel)
	ud.n16(n)
	for _, ch := range c.channels {
		ud.u16(ch)
	}
	ud.zeros(2 * pad)

	inner := []byte{0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00, 'M', 'c', 'D', 'n'}
	inner = appendPERLength(inner, len(ud.b))
	inner = append(inner, ud.b...)
	gcc := []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
	gcc = appendPERLength(gcc, len(inner))
	gcc = append(gcc, inner...)

	var params []byte
	for _, v := range []int{34, 3, 0, 1, 0, 1, 0xfff8, 2} {
		params = append(params, berInt(v)...)
	}
	var body []byte
	body = append(body, 0x0a, 0x01, 0x00) // result: rt-successful
	body = append(body, 0x02, 0x01, 0x00) // calledConnectId
	body = append(body, berTLV([]byte{0x30}, params)...)
	body = append(body, berTLV([]byte{0x04}, gcc)...)
	return berTLV([]byte{0x7f, 0x66}, body)
}

// sendData reads an MCS Send Data Request: its channel and payload.
func sendData(data []byte) (uint16, []byte, error) {
	r := buf{b: data[1:]}
	r.u16be() // initiator
	ch := r.u16be()
	r.u8() // dataPriority, segmentation
	n := r.perLength()
	payload := r.bytes(n)
	if r.err != nil {
		return 0, nil, r.err
	}
	return ch, payload, nil
}

// clientInfo reads the Client Info PDU (2.2.1.11).
func (c *Conn) clientInfo(p []byte) error {
	r := buf{b: p}
	flags := r.u16()
	r.u16() // flagsHi
	if flags&secInfoPkt == 0 {
		return protoErr("expected the Client Info PDU")
	}
	r.u32() // CodePage
	infoFlags := r.u32()
	cbDomain, cbUser, cbPassword := int(r.u16()), int(r.u16()), int(r.u16())
	cbShell, cbDir := int(r.u16()), int(r.u16())
	if r.err != nil {
		return r.err
	}
	for _, n := range []int{cbDomain, cbUser, cbPassword, cbShell, cbDir} {
		if n > clientInfoMaxText {
			return protoErr("Client Info field of %d bytes", n)
		}
	}
	null := 1
	if infoFlags&infoUnicode != 0 {
		null = 2
	}
	text := func(n int) string {
		b := r.bytes(n + null)
		if r.err != nil {
			return ""
		}
		b = b[:n]
		if null == 2 {
			return utf16z(b)
		}
		return strings.TrimRight(string(b), "\x00")
	}
	c.Info.Domain = text(cbDomain)
	c.Info.User = text(cbUser)
	c.Info.Password = text(cbPassword)
	if r.err != nil {
		return r.err
	}
	return nil
}

// utf16z decodes little-endian UTF-16 up to its first NUL.
func utf16z(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

// write sends b whole.
func (c *Conn) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.tc.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := c.tc.Write(b)
	return err
}

// Close closes the connection.
func (c *Conn) Close() error { return c.tc.Close() }

// RemoteAddr is the client's address.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }
