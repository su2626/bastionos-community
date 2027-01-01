// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package rdptest is a minimal RDP client for tests (ADR-0109): it
// connects as a native client does (X.224 asking for TLS, MCS, Client
// Info, capabilities, finalization) and reads what the server sends.
package rdptest

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
	"unicode/utf16"
)

// Client is a connected client.
type Client struct {
	nc net.Conn
	c  *tls.Conn
	r  *bufio.Reader
	// ErrorInfo is the last Set Error Info code the server sent.
	ErrorInfo uint32
	// Width and Height are those of the last Demand Active.
	Width, Height int

	channels []string
	partial  map[uint16][]byte
	queued   []Update // channel messages read during an activation
	wmu      sync.Mutex
}

// Options of a client.
type Options struct {
	User, Password string
	Width, Height  int
	Bpp            int // 16, 24 or 32
	KeyboardLayout uint32
	// Channels are the static channels asked for; nil asks for cliprdr.
	Channels []string
}

func tpkt(x224 []byte) []byte {
	n := 4 + len(x224)
	return append([]byte{3, 0, byte(n >> 8), byte(n)}, x224...) //nolint:gosec // test PDUs are small
}

func data(p []byte) []byte { return tpkt(append([]byte{0x02, 0xf0, 0x80}, p...)) }

func perLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)} //nolint:gosec // test values are small
	}
	return []byte{byte(0x80 | n>>8), byte(n)} //nolint:gosec // test values are small
}

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)} //nolint:gosec // test values are small
	}
	return []byte{0x82, byte(n >> 8), byte(n)} //nolint:gosec // test values are small
}

//nolint:gosec // test values fit
func le16(b []byte, v int) []byte { return binary.LittleEndian.AppendUint16(b, uint16(v)) }

//nolint:gosec // test values fit
func le32(b []byte, v int) []byte { return binary.LittleEndian.AppendUint32(b, uint32(v)) }

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = le16(b, int(u))
	}
	return b
}

// Dial connects to addr and runs the connection up to the first bitmap the
// server may send. A refused connection returns the server's error.
func Dial(addr string, o Options) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nc, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))
	cr := []byte{0, 0xe0, 0, 0, 0, 0, 0}
	cr = append(cr, "Cookie: mstshash=test\r\n"...)
	cr = append(cr, 0x01, 0x00, 0x08, 0x00, 0x03, 0, 0, 0) // TLS, CredSSP
	cr[0] = byte(len(cr) - 1)                              //nolint:gosec // test values are small
	if _, err := nc.Write(tpkt(cr)); err != nil {
		return nil, err
	}
	cc := make([]byte, 19)
	if _, err := io.ReadFull(nc, cc); err != nil {
		return nil, err
	}
	if cc[11] != 0x02 || cc[15] != 0x01 {
		return nil, fmt.Errorf("negotiation refused: % x", cc)
	}
	tc := tls.Client(nc, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- a test client
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	c := &Client{nc: nc, c: tc, r: bufio.NewReader(tc), channels: o.Channels, partial: map[uint16][]byte{}}
	if c.channels == nil {
		c.channels = []string{"cliprdr"}
	}
	if err := c.connect(o); err != nil {
		return nil, err
	}
	_ = nc.SetWriteDeadline(time.Time{})
	return c, nil
}

func (c *Client) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.c.Write(b)
	return err
}

func (c *Client) connect(o Options) error {
	// Client Core Data, up to earlyCapabilityFlags.
	core := le32(nil, 0x00080004)
	core = le16(core, o.Width)
	core = le16(core, o.Height)
	core = le16(core, 0xca01)
	core = le16(core, 0xaa03)
	core = le32(core, int(o.KeyboardLayout))
	core = le32(core, 2600)
	core = append(core, make([]byte, 32)...)
	core = le32(core, 4)
	core = le32(core, 0)
	core = le32(core, 12)
	core = append(core, make([]byte, 64)...)
	core = le16(core, 0xca01)
	core = le16(core, 1)
	core = le32(core, 0)
	high, want := 16, 0
	switch o.Bpp {
	case 24:
		high = 24
	case 32:
		high, want = 24, 0x0002
	}
	core = le16(core, high)
	core = le16(core, 0x000f) // 24, 16, 15, 32 bits
	core = le16(core, 0x0001|want)
	var blocks []byte
	blocks = le16(blocks, 0xc001)
	blocks = le16(blocks, 4+len(core))
	blocks = append(blocks, core...)
	net := le32(nil, len(c.channels))
	for _, ch := range c.channels {
		name := make([]byte, 8)
		copy(name, ch)
		net = append(net, name...)
		net = le32(net, 0xc0a00000)
	}
	blocks = le16(blocks, 0xc003)
	blocks = le16(blocks, 4+len(net))
	blocks = append(blocks, net...)
	gcc := []byte{0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00, 'D', 'u', 'c', 'a'}
	gcc = append(gcc, perLen(len(blocks))...)
	gcc = append(gcc, blocks...)
	ud := []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
	ud = append(ud, perLen(len(gcc))...)
	ud = append(ud, gcc...)
	params := []byte{0x02, 0x01, 0x22, 0x02, 0x01, 0x02, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x02}
	var body []byte
	body = append(body, 0x04, 0x01, 0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xff)
	for range 3 {
		body = append(body, 0x30)
		body = append(body, berLen(len(params))...)
		body = append(body, params...)
	}
	body = append(body, 0x04)
	body = append(body, berLen(len(ud))...)
	body = append(body, ud...)
	ci := append([]byte{0x7f, 0x65}, berLen(len(body))...)
	ci = append(ci, body...)
	if err := c.write(data(ci)); err != nil {
		return err
	}
	if _, err := c.slow(); err != nil { // Connect Response
		return err
	}
	if err := c.write(data([]byte{0x04, 0x01, 0x00, 0x01, 0x00})); err != nil {
		return err
	}
	if err := c.write(data([]byte{0x28})); err != nil {
		return err
	}
	p, err := c.slow()
	if err != nil {
		return fmt.Errorf("attach user: %w", err)
	} else if len(p) < 4 || p[0]>>2 != 11 {
		return fmt.Errorf("attach user: % x", p)
	}
	initiator := p[2:4]
	user := 1001 + int(binary.BigEndian.Uint16(initiator))
	joins := []int{user, 1003}
	for k := range c.channels {
		joins = append(joins, 1004+k)
	}
	// Every channel has its own ID: mstsc never ends its joins otherwise.
	seen := map[int]bool{}
	for _, ch := range joins {
		if seen[ch] {
			return fmt.Errorf("channel %d given twice", ch)
		}
		seen[ch] = true
	}
	for _, ch := range joins {
		if err := c.write(data([]byte{0x38, initiator[0], initiator[1], byte(ch >> 8), byte(ch)})); err != nil { //nolint:gosec // test values are small
			return err
		}
		if p, err := c.slow(); err != nil {
			return fmt.Errorf("channel join: %w", err)
		} else if len(p) == 0 || p[0]>>2 != 15 {
			return fmt.Errorf("channel join: % x", p)
		}
	}
	// Client Info PDU.
	info := le16(nil, 0x0040)
	info = le16(info, 0)
	info = le32(info, 0)
	info = le32(info, 0x00000010|0x00000001|0x00000002) // unicode, mouse, disable ctrl-alt-del
	name, pw := utf16le(o.User), utf16le(o.Password)
	info = le16(info, 0)
	info = le16(info, len(name))
	info = le16(info, len(pw))
	info = le16(info, 0)
	info = le16(info, 0)
	info = append(info, 0, 0)
	info = append(append(info, name...), 0, 0)
	info = append(append(info, pw...), 0, 0)
	info = append(info, 0, 0, 0, 0)
	if err := c.io(info); err != nil {
		return err
	}
	// The license, then the Demand Active (or a refusal).
	for {
		p, err := c.slow()
		if err != nil {
			return err
		}
		pdu, err := ioPayload(p)
		if err != nil {
			return err
		}
		if pdu == nil {
			continue
		}
		if binary.LittleEndian.Uint16(pdu)&0x0080 != 0 && len(pdu) > 4 && pdu[4] == 0xff {
			// mstsc fails ("Fatal error", code 5) when a server sets
			// EXTENDED_ERROR_MSG_SUPPORTED: only the version is allowed.
			if len(pdu) < 6 || pdu[5] != 0x03 {
				return fmt.Errorf("rdptest: license preamble % x", pdu[4:min(len(pdu), 8)])
			}
			continue // the license
		}
		typ := binary.LittleEndian.Uint16(pdu[2:]) & 0x0f
		if typ == 0x7 {
			c.shareData(pdu)
			continue
		}
		if typ == 0x1 {
			c.demandActive(pdu)
			break
		}
	}
	return c.confirm()
}

// demandActive reads the desktop size of a Demand Active PDU.
func (c *Client) demandActive(pdu []byte) {
	b := pdu[6:]
	lsd := int(binary.LittleEndian.Uint16(b[4:]))
	caps := b[8+lsd+4:]
	for len(caps) >= 4 {
		typ, l := binary.LittleEndian.Uint16(caps), int(binary.LittleEndian.Uint16(caps[2:]))
		if l < 4 || l > len(caps) {
			return
		}
		if typ == 2 {
			c.Width = int(binary.LittleEndian.Uint16(caps[4+8:]))
			c.Height = int(binary.LittleEndian.Uint16(caps[4+10:]))
		}
		caps = caps[l:]
	}
}

// confirm answers a Demand Active and finalizes.
func (c *Client) confirm() error {
	var caps []byte
	general := make([]byte, 20)
	binary.LittleEndian.PutUint16(general[10:], 0x0001|0x0400)
	caps = le16(caps, 1)
	caps = le16(caps, 24)
	caps = append(caps, general...)
	bitmap := make([]byte, 24)
	binary.LittleEndian.PutUint16(bitmap[14:], 1)
	caps = le16(caps, 2)
	caps = le16(caps, 28)
	caps = append(caps, bitmap...)
	caps = le16(caps, 8)
	caps = le16(caps, 10)
	caps = append(caps, 1, 0, 25, 0, 25, 0)
	ca := le32(nil, 0x000103ea)
	ca = le16(ca, 1002)
	ca = le16(ca, 4)
	ca = le16(ca, 4+len(caps))
	ca = append(ca, 'M', 'S', 'T', 'S')
	ca = le16(ca, 3)
	ca = le16(ca, 0)
	ca = append(ca, caps...)
	if err := c.io(shareControl(0x3, ca)); err != nil {
		return err
	}
	for _, p := range []struct {
		typ  byte
		body []byte
	}{
		{0x1f, []byte{1, 0, 0xea, 0x03}},
		{0x14, []byte{4, 0, 0, 0, 0, 0, 0, 0}},
		{0x14, []byte{1, 0, 0, 0, 0, 0, 0, 0}},
		{0x27, []byte{0, 0, 0, 0, 3, 0, 0x32, 0}},
	} {
		if err := c.io(shareData(p.typ, p.body)); err != nil {
			return err
		}
	}
	for {
		p, err := c.slow()
		if err != nil {
			return err
		}
		if u, done, ok, _ := c.channelChunk(p); ok {
			if done {
				c.queued = append(c.queued, u)
			}
			continue
		}
		pdu, err := ioPayload(p)
		if err != nil || pdu == nil {
			continue
		}
		if c.shareData(pdu) == 0x28 {
			return nil
		}
	}
}

// shareData reads a Share Data PDU and returns its type.
func (c *Client) shareData(pdu []byte) byte {
	if len(pdu) < 18 || binary.LittleEndian.Uint16(pdu[2:])&0x0f != 0x7 {
		return 0
	}
	typ := pdu[14]
	if typ == 0x2f && len(pdu) >= 22 {
		c.ErrorInfo = binary.LittleEndian.Uint32(pdu[18:])
	}
	return typ
}

func shareControl(typ int, body []byte) []byte {
	b := le16(nil, 6+len(body))
	b = le16(b, typ|0x10)
	b = le16(b, 1007)
	return append(b, body...)
}

func shareData(typ byte, body []byte) []byte {
	b := le32(nil, 0x000103ea)
	b = append(b, 0, 1)
	b = le16(b, len(body)+4)
	b = append(b, typ, 0, 0, 0)
	return shareControl(0x7, append(b, body...))
}

// io sends p on the I/O channel.
func (c *Client) io(p []byte) error {
	b := []byte{0x64, 0x00, 0x06, 0x03, 0xeb, 0x70}
	b = append(b, perLen(len(p))...)
	return c.write(data(append(b, p...)))
}

// ioPayload returns the payload of a Send Data Indication on the I/O
// channel, nil for another PDU; a Disconnect Provider Ultimatum is io.EOF.
func ioPayload(p []byte) ([]byte, error) {
	ch, b, err := sendData(p)
	if err != nil || b == nil || ch != 1003 {
		return nil, err
	}
	return b, nil
}

// sendData returns the channel and payload of a Send Data Indication.
func sendData(p []byte) (uint16, []byte, error) {
	switch p[0] >> 2 {
	case 8:
		return 0, nil, io.EOF
	case 26:
	default:
		return 0, nil, nil
	}
	if len(p) < 7 {
		return 0, nil, errors.New("short send data")
	}
	ch := binary.BigEndian.Uint16(p[3:])
	b := p[6:]
	n := int(b[0])
	if n&0x80 != 0 {
		n = int(b[0]&0x7f)<<8 | int(b[1])
		b = b[2:]
	} else {
		b = b[1:]
	}
	if n > len(b) {
		return 0, nil, errors.New("short send data")
	}
	return ch, b[:n], nil
}

// slow reads the next slow-path PDU's MCS payload, skipping fast-path
// output.
func (c *Client) slow() ([]byte, error) {
	for {
		fast, p, err := c.frame()
		if err != nil {
			return nil, err
		}
		if !fast {
			return p, nil
		}
	}
}

// frame reads one PDU: a TPKT's MCS payload, or a fast-path update PDU.
func (c *Client) frame() (bool, []byte, error) {
	b0, err := c.r.ReadByte()
	if err != nil {
		return false, nil, err
	}
	if b0 == 0x03 {
		h := make([]byte, 3)
		if _, err := io.ReadFull(c.r, h); err != nil {
			return false, nil, err
		}
		n := int(binary.BigEndian.Uint16(h[1:]))
		p := make([]byte, n-4)
		if _, err := io.ReadFull(c.r, p); err != nil {
			return false, nil, err
		}
		if len(p) < 3 {
			return false, nil, errors.New("short TPKT")
		}
		return false, p[3:], nil
	}
	l1, err := c.r.ReadByte()
	if err != nil {
		return false, nil, err
	}
	n, hdr := int(l1), 2
	if l1&0x80 != 0 {
		l2, err := c.r.ReadByte()
		if err != nil {
			return false, nil, err
		}
		n, hdr = int(l1&0x7f)<<8|int(l2), 3
	}
	p := make([]byte, n-hdr)
	if _, err := io.ReadFull(c.r, p); err != nil {
		return false, nil, err
	}
	return true, p, nil
}

// Bitmap is one rectangle of a bitmap update.
type Bitmap struct {
	Left, Top, Right, Bottom, Width, Height, Bpp int
	Data                                         []byte
}

// Update is what one PDU of the server carried.
type Update struct {
	Bitmaps []Bitmap
	// Pointer is set for a pointer update: "new", "null" or "default".
	Pointer string
	// Reactivated: a Demand Active (a resize) was answered.
	Reactivated bool
	// Channel and Data are a whole message of a static channel.
	Channel string
	Data    []byte
}

// Next reads the next update; io.EOF when the server disconnected.
func (c *Client) Next(timeout time.Duration) (Update, error) {
	if len(c.queued) > 0 {
		u := c.queued[0]
		c.queued = c.queued[1:]
		return u, nil
	}
	_ = c.nc.SetReadDeadline(time.Now().Add(timeout))
	for {
		fast, p, err := c.frame()
		if err != nil {
			return Update{}, err
		}
		if !fast {
			u, done, ok, err := c.channelChunk(p)
			if err != nil {
				return Update{}, err
			}
			if ok {
				if done {
					return u, nil
				}
				continue
			}
			pdu, err := ioPayload(p)
			if err != nil {
				return Update{}, err
			}
			if pdu == nil {
				continue
			}
			if binary.LittleEndian.Uint16(pdu[2:])&0x0f == 0x1 {
				c.demandActive(pdu)
				if err := c.confirm(); err != nil {
					return Update{}, err
				}
				return Update{Reactivated: true}, nil
			}
			c.shareData(pdu)
			continue
		}
		code := p[0] & 0x0f
		size := int(binary.LittleEndian.Uint16(p[1:]))
		d := p[3 : 3+size]
		switch code {
		case 0x1:
			var u Update
			n := int(binary.LittleEndian.Uint16(d[2:]))
			d = d[4:]
			for range n {
				v := make([]int, 9)
				for i := range v {
					v[i] = int(binary.LittleEndian.Uint16(d[2*i:]))
				}
				d = d[18:]
				u.Bitmaps = append(u.Bitmaps, Bitmap{Left: v[0], Top: v[1], Right: v[2], Bottom: v[3], Width: v[4], Height: v[5], Bpp: v[6], Data: d[:v[8]]})
				d = d[v[8]:]
			}
			return u, nil
		case 0x5:
			return Update{Pointer: "null"}, nil
		case 0x6:
			return Update{Pointer: "default"}, nil
		case 0xb:
			return Update{Pointer: "new"}, nil
		}
	}
}

// channelChunk takes a chunk of a static channel; ok when p was one, and
// a whole message in u when it completed one.
func (c *Client) channelChunk(p []byte) (u Update, done, ok bool, err error) {
	ch, chunk, err := sendData(p)
	if err != nil || ch < 1004 || int(ch-1004) >= len(c.channels) || len(chunk) < 8 {
		return Update{}, false, false, err
	}
	flags := binary.LittleEndian.Uint32(chunk[4:])
	if flags&1 != 0 {
		c.partial[ch] = nil
	}
	c.partial[ch] = append(c.partial[ch], chunk[8:]...)
	if flags&2 == 0 {
		return Update{}, false, true, nil
	}
	data := c.partial[ch]
	delete(c.partial, ch)
	return Update{Channel: c.channels[ch-1004], Data: data}, true, true, nil
}

// SendChannel sends data on the static channel name, in chunks of 1600.
func (c *Client) SendChannel(name string, msg []byte) error {
	k := -1
	for i, n := range c.channels {
		if n == name {
			k = i
		}
	}
	if k < 0 {
		return errors.New("channel not asked for")
	}
	for off := 0; ; {
		n := min(1600, len(msg)-off)
		flags := 0
		if off == 0 {
			flags |= 1
		}
		if off+n == len(msg) {
			flags |= 2
		}
		chunk := le32(le32(nil, len(msg)), flags)
		chunk = append(chunk, msg[off:off+n]...)
		b := []byte{0x64, 0x00, 0x06, byte((1004 + k) >> 8), byte(1004 + k), 0x70} //nolint:gosec // test values are small
		b = append(b, perLen(len(chunk))...)
		if err := c.write(data(append(b, chunk...))); err != nil {
			return err
		}
		off += n
		if off >= len(msg) {
			return nil
		}
	}
}

// Key sends a scan code, pressed or released (fast path).
func (c *Client) Key(code byte, release bool) error {
	flags := byte(0)
	if release {
		flags = 0x01
	}
	return c.write([]byte{0x04, 0x04, flags, code})
}

// Mouse sends pointer flags at x, y (fast path).
func (c *Client) Mouse(flags uint16, x, y int) error {
	b := []byte{0x04, 0x09, 0x20}
	b = le16(b, int(flags))
	b = le16(b, x)
	b = le16(b, y)
	return c.write(b)
}

// Close disconnects.
func (c *Client) Close() error {
	_ = c.write(data([]byte{0x21, 0x80}))
	return c.c.Close()
}
