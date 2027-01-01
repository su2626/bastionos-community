// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rdpsrv

import (
	"errors"
	"image"
	"io"
)

// Share Control PDU types (2.2.8.1.1.1.1) and Share Data PDU types
// (2.2.8.1.1.1.2).
const (
	pduDemandActive  = 0x1
	pduConfirmActive = 0x3
	pduDeactivateAll = 0x6
	pduData          = 0x7

	data2Control          = 0x14
	data2Input            = 0x1c
	data2Synchronize      = 0x1f
	data2RefreshRect      = 0x21
	data2SuppressOutput   = 0x23
	data2ShutdownRequest  = 0x24
	data2FontList         = 0x27
	data2FontMap          = 0x28
	data2SetErrorInfo     = 0x2f
	ctrlRequestControl    = 0x0001
	ctrlGrantedControl    = 0x0002
	ctrlCooperate         = 0x0004
	fastPathOutputSupport = 0x0001
)

// Error codes of the Set Error Info PDU (2.2.5.1.1) that mstsc explains.
const (
	// ErrInfoRPCDisconnect: disconnected by an administrative tool.
	ErrInfoRPCDisconnect uint32 = 0x00000001
	// ErrInfoIdleTimeout: the session's time limit was reached.
	ErrInfoIdleTimeout uint32 = 0x00000003
	// ErrInfoLogonTimeout: the session's time limit expired.
	ErrInfoLogonTimeout uint32 = 0x00000004
	// ErrInfoServerDenied: the server denied the connection.
	ErrInfoServerDenied uint32 = 0x00000007
	// ErrInfoInsufficientPrivileges: the user may not open the session.
	ErrInfoInsufficientPrivileges uint32 = 0x00000009
	// ErrInfoLogoff: the user logged off the remote session.
	ErrInfoLogoff uint32 = 0x0000000c
)

// Kind of input event.
type Kind int

// Input events.
const (
	// Key: a scan code (Code), pressed or released.
	Key Kind = iota + 1
	// Unicode: a UTF-16 code unit typed (Code).
	Unicode
	// Mouse: pointer flags (PointerFlags) at X, Y.
	Mouse
	// MouseX: extended buttons at X, Y.
	MouseX
	// Sync: the client's lock keys (Locks).
	Sync
	// Refresh: the client wants Rect (all of it when empty) drawn again,
	// also sent once the session is active.
	Refresh
	// Suppress and Resume: the client stops and starts wanting updates
	// (minimized).
	Suppress
	Resume
	// Channel: a whole message (Data) on the static virtual channel
	// Channel (lower case: cliprdr, rdpdr), ADR-0135.
	Channel
)

// Pointer flags of mouse events (2.2.8.1.1.3.1.1.3).
const (
	PtrWheelNegative = 0x0100
	PtrWheel         = 0x0200
	PtrHWheel        = 0x0400
	PtrMove          = 0x0800
	PtrButton1       = 0x1000 // left
	PtrButton2       = 0x2000 // right
	PtrButton3       = 0x4000 // middle
	PtrDown          = 0x8000
)

// Lock keys of a Sync event.
const (
	LockScroll = 0x1
	LockNum    = 0x2
	LockCaps   = 0x4
	LockKana   = 0x8
)

// Event is one input event of the client.
type Event struct {
	Kind Kind
	// Code is the scan code of a Key, the UTF-16 unit of a Unicode.
	Code uint16
	// Release, Extended (E0) and Extended1 (E1) qualify a Key; Release a
	// Unicode.
	Release, Extended, Extended1 bool
	PointerFlags                 uint16
	X, Y                         int
	Locks                        uint32
	Rect                         image.Rectangle
	// Channel and Data are those of a Channel event.
	Channel string
	Data    []byte
}

// sendIO sends payload on the I/O channel (MCS Send Data Indication).
func (c *Conn) sendIO(payload []byte) error {
	o := w{}
	o.u8(0x68) // sendDataIndication
	o.u16be(ioChannel - mcsBase)
	o.u16be(ioChannel)
	o.u8(0x70)
	o.perLength(len(payload))
	o.bytes(payload)
	return c.write(tpktData(o.b))
}

func shareControl(typ uint16, body []byte) []byte {
	o := w{}
	o.n16(6 + len(body))
	o.u16(typ | 0x10)
	o.u16(serverSource)
	o.bytes(body)
	return o.b
}

func shareData(typ2 byte, body []byte) []byte {
	o := w{}
	o.u32(shareID)
	o.u8(0)
	o.u8(1) // STREAM_LOW
	o.n16(len(body) + 4)
	o.u8(typ2)
	o.u8(0)
	o.u16(0)
	o.bytes(body)
	return shareControl(pduData, o.b)
}

// License tells the client that it needs no license (2.2.1.12: a License
// Error PDU of STATUS_VALID_CLIENT).
func (c *Conn) License() error {
	o := w{}
	o.u16(secLicensePkt)
	o.u16(0)
	o.u8(0xff)  // ERROR_ALERT
	o.u8(0x03)  // PREAMBLE_VERSION_3_0 alone: mstsc crashes on a server's EXTENDED_ERROR_MSG_SUPPORTED
	o.u16(16)   // wMsgSize
	o.u32(0x07) // STATUS_VALID_CLIENT
	o.u32(0x02) // ST_NO_TRANSITION
	o.u16(0x04) // BB_ERROR_BLOB
	o.u16(0)
	return c.sendIO(o.b)
}

// Activate offers the client a desktop of width x height (Demand Active
// PDU). The client answers, and the session is active, while ReadEvent
// runs: it returns a Refresh then.
func (c *Conn) Activate(width, height int) error {
	c.mu.Lock()
	c.width, c.height = width, height
	c.active = false
	c.mu.Unlock()
	return c.sendIO(c.demandActive(width, height))
}

// Resize offers the client a desktop of another size, through a
// deactivation and reactivation; false when the client cannot resize.
func (c *Conn) Resize(width, height int) (bool, error) {
	c.mu.Lock()
	can := c.caps.desktopResize
	same := c.width == width && c.height == height
	c.mu.Unlock()
	if !can || same {
		return false, nil
	}
	o := w{}
	o.u32(shareID)
	o.u16(1) // lengthSourceDescriptor
	o.u8(0)
	if err := c.sendIO(shareControl(pduDeactivateAll, o.b)); err != nil {
		return false, err
	}
	return true, c.Activate(width, height)
}

// Size is the client's desktop.
func (c *Conn) Size() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.width, c.height
}

// Active reports whether updates may be sent.
func (c *Conn) Active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func capability(typ uint16, body []byte) []byte {
	o := w{}
	o.u16(typ)
	o.n16(4 + len(body))
	o.bytes(body)
	return o.b
}

func (c *Conn) demandActive(width, height int) []byte {
	var caps [][]byte
	g := w{} // General
	g.u16(4) // OSMAJORTYPE_UNIX
	g.u16(0)
	g.u16(0x0200) // TS_CAPS_PROTOCOLVERSION
	g.u16(0)
	g.u16(0)
	g.u16(0x0001 | 0x0004 | 0x0400) // fast-path output, long credentials, no bitmap compression header
	g.u16(0)
	g.u16(0)
	g.u16(0)
	g.u8(1) // refreshRectSupport
	g.u8(1) // suppressOutputSupport
	caps = append(caps, capability(1, g.b))
	b := w{} // Bitmap
	b.n16(c.Info.Bpp)
	b.u16(1)
	b.u16(1)
	b.u16(1)
	b.n16(width)
	b.n16(height)
	b.u16(0)
	b.u16(1) // desktopResizeFlag
	b.u16(1) // bitmapCompressionFlag
	b.u8(0)
	b.u8(0x08) // DRAW_ALLOW_SKIP_ALPHA
	b.u16(1)
	b.u16(0)
	caps = append(caps, capability(2, b.b))
	or := w{} // Order: none
	or.zeros(16 + 4)
	or.u16(1)
	or.u16(20)
	or.u16(0)
	or.u16(1)
	or.u16(0)
	or.u16(0x0002 | 0x0008 | 0x0020) // NEGOTIATEORDERSUPPORT, ZEROBOUNDSDELTASSUPPORT, COLORINDEXSUPPORT
	or.zeros(32)
	or.zeros(2 + 2 + 4 + 4 + 2 + 2 + 2 + 2)
	caps = append(caps, capability(3, or.b))
	p := w{} // Pointer
	p.u16(1)
	p.u16(25)
	p.u16(25)
	caps = append(caps, capability(8, p.b))
	in := w{} // Input
	in.u16(0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020)
	in.u16(0)
	in.zeros(4 + 4 + 4 + 4 + 64)
	caps = append(caps, capability(13, in.b))
	vc := w{} // Virtual Channel
	vc.u32(0)
	vc.u32(1600)
	caps = append(caps, capability(20, vc.b))
	caps = append(caps, capability(14, []byte{0x01, 0x00, 0x00, 0x00}))                                  // Font
	caps = append(caps, capability(9, []byte{byte(serverSource & 0xff), byte(serverSource >> 8), 0, 0})) // Share
	caps = append(caps, capability(10, []byte{0x06, 0x00, 0x00, 0x00}))                                  // Color Table Cache

	var all []byte
	for _, cp := range caps {
		all = append(all, cp...)
	}
	o := w{}
	o.u32(shareID)
	o.u16(4) // lengthSourceDescriptor
	o.n16(4 + len(all))
	o.raw('R', 'D', 'P', 0)
	o.n16(len(caps))
	o.u16(0)
	o.bytes(all)
	o.u32(0) // sessionId
	return shareControl(pduDemandActive, o.b)
}

// ReadEvent returns the client's next input event, answering what the
// protocol needs meanwhile (the capability exchange, finalization). It
// returns io.EOF when the client disconnects.
func (c *Conn) ReadEvent() (Event, error) {
	for {
		if len(c.pendingEvents) > 0 {
			e := c.pendingEvents[0]
			c.pendingEvents = c.pendingEvents[1:]
			return e, nil
		}
		f, err := readFrame(c.r)
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return Event{}, io.EOF
			}
			return Event{}, err
		}
		if f.fast {
			if err := c.fastInput(f); err != nil {
				return Event{}, err
			}
			continue
		}
		data, err := x224Data(f.body)
		if err != nil {
			return Event{}, err
		}
		if len(data) == 0 {
			return Event{}, protoErr("empty MCS PDU")
		}
		switch data[0] >> 2 {
		case 25: // sendDataRequest
			ch, payload, err := sendData(data)
			if err != nil {
				return Event{}, err
			}
			if ch == ioChannel {
				if err := c.slow(payload); err != nil {
					return Event{}, err
				}
				continue
			}
			name, msg, err := c.channelChunk(ch, payload)
			if err != nil {
				return Event{}, err
			}
			if name != "" {
				return Event{Kind: Channel, Channel: name, Data: msg}, nil
			}
		case 8: // disconnectProviderUltimatum
			return Event{}, io.EOF
		}
	}
}

func (c *Conn) push(e Event) { c.pendingEvents = append(c.pendingEvents, e) }

// slow handles a slow-path PDU on the I/O channel.
func (c *Conn) slow(p []byte) error {
	r := buf{b: p}
	total := r.u16()
	if total == 0x8000 {
		return nil // a flow control PDU
	}
	typ := r.u16() & 0x0f
	r.u16() // pduSource
	if r.err != nil {
		return r.err
	}
	switch typ {
	case pduConfirmActive:
		return c.confirmActive(r)
	case pduData:
	default:
		return nil
	}
	r.u32() // shareId
	r.u8()
	r.u8()
	r.u16()
	typ2 := r.u8()
	compressed := r.u8()
	r.u16()
	if r.err != nil {
		return r.err
	}
	if compressed&0x20 != 0 { // PACKET_COMPRESSED: never negotiated
		return protoErr("compressed PDU")
	}
	switch typ2 {
	case data2Synchronize:
		o := w{}
		o.u16(1) // SYNCMSGTYPE_SYNC
		o.u16(userChannel)
		return c.sendIO(shareData(data2Synchronize, o.b))
	case data2Control:
		action := r.u16()
		o := w{}
		switch action {
		case ctrlCooperate:
			o.u16(ctrlCooperate)
			o.u16(0)
			o.u32(0)
		case ctrlRequestControl:
			o.u16(ctrlGrantedControl)
			o.u16(userChannel)
			o.u32(serverSource)
		default:
			return nil
		}
		return c.sendIO(shareData(data2Control, o.b))
	case data2FontList:
		o := w{}
		o.u16(0)
		o.u16(0)
		o.u16(0x0003) // FONTMAP_FIRST, FONTMAP_LAST
		o.u16(4)
		if err := c.sendIO(shareData(data2FontMap, o.b)); err != nil {
			return err
		}
		c.mu.Lock()
		c.active = true
		c.mu.Unlock()
		c.push(Event{Kind: Refresh})
	case data2Input:
		return c.slowInput(r)
	case data2RefreshRect:
		n := int(r.u8())
		r.skip(3)
		for range n {
			left, top, right, bottom := int(r.u16()), int(r.u16()), int(r.u16()), int(r.u16())
			if r.err != nil {
				return r.err
			}
			c.push(Event{Kind: Refresh, Rect: image.Rect(left, top, right+1, bottom+1)})
		}
	case data2SuppressOutput:
		if r.u8() == 0 {
			c.push(Event{Kind: Suppress})
		} else {
			c.push(Event{Kind: Resume})
			c.push(Event{Kind: Refresh})
		}
	case data2ShutdownRequest:
		return io.EOF
	}
	return r.err
}

// confirmActive reads the client's capabilities (2.2.1.13.2).
func (c *Conn) confirmActive(r buf) error {
	r.u32() // shareId
	r.u16() // originatorId
	lsd := int(r.u16())
	r.u16() // lengthCombinedCapabilities
	r.skip(lsd)
	n := int(r.u16())
	r.u16()
	if r.err != nil {
		return r.err
	}
	var caps clientCaps
	for range n {
		typ := r.u16()
		l := int(r.u16())
		body := r.bytes(l - 4)
		if r.err != nil {
			return r.err
		}
		cb := buf{b: body}
		switch typ {
		case 1: // General
			cb.skip(10)
			caps.fastPathOutput = cb.u16()&fastPathOutputSupport != 0
		case 2: // Bitmap
			cb.skip(14)
			caps.desktopResize = cb.u16() != 0
		case 8: // Pointer
			caps.colorPointer = cb.u16() != 0
			cb.u16()
			caps.pointerCache = int(cb.u16())
		case 27: // Large Pointer
			caps.largePointer = cb.u16()&0x1 != 0
		}
	}
	if !caps.fastPathOutput {
		return protoErr("the client does not take fast-path updates")
	}
	c.mu.Lock()
	c.caps = caps
	c.mu.Unlock()
	return nil
}

// fastInput reads a fast-path input PDU (2.2.8.1.2).
func (c *Conn) fastInput(f frame) error {
	if f.header&0xc0 != 0 {
		return protoErr("encrypted fast-path input")
	}
	r := buf{b: f.body}
	n := int(f.header>>2) & 0x0f
	if n == 0 {
		n = int(r.u8())
	}
	for range n {
		h := r.u8()
		code, flags := h>>5, h&0x1f
		switch code {
		case 0: // scan code
			k := r.u8()
			c.push(Event{Kind: Key, Code: uint16(k), Release: flags&0x01 != 0, Extended: flags&0x02 != 0, Extended1: flags&0x04 != 0})
		case 1, 2: // mouse, extended mouse
			pf, x, y := r.u16(), int(r.u16()), int(r.u16())
			k := Mouse
			if code == 2 {
				k = MouseX
			}
			c.push(Event{Kind: k, PointerFlags: pf, X: x, Y: y})
		case 3: // synchronize
			c.push(Event{Kind: Sync, Locks: uint32(flags)})
		case 4: // unicode
			c.push(Event{Kind: Unicode, Code: r.u16(), Release: flags&0x01 != 0})
		case 5: // relative mouse: never advertised
			r.skip(6)
		case 6: // quality of experience timestamp
			r.skip(4)
		default:
			return protoErr("fast-path input event %d", code)
		}
		if r.err != nil {
			return r.err
		}
	}
	return nil
}

// slowInput reads the events of an Input Event PDU (2.2.8.1.1.3).
func (c *Conn) slowInput(r buf) error {
	n := int(r.u16())
	r.u16()
	for range n {
		r.u32() // eventTime
		typ := r.u16()
		switch typ {
		case 0x0000: // synchronize
			r.u16()
			c.push(Event{Kind: Sync, Locks: r.u32()})
		case 0x0004: // scan code
			fl, k := r.u16(), r.u16()
			r.u16()
			c.push(Event{Kind: Key, Code: k & 0xff, Release: fl&0x8000 != 0, Extended: fl&0x0100 != 0, Extended1: fl&0x0200 != 0})
		case 0x0005: // unicode
			fl, u := r.u16(), r.u16()
			r.u16()
			c.push(Event{Kind: Unicode, Code: u, Release: fl&0x8000 != 0})
		case 0x8001, 0x8002: // mouse, extended mouse
			pf, x, y := r.u16(), int(r.u16()), int(r.u16())
			k := Mouse
			if typ == 0x8002 {
				k = MouseX
			}
			c.push(Event{Kind: k, PointerFlags: pf, X: x, Y: y})
		default:
			r.skip(6)
		}
		if r.err != nil {
			return r.err
		}
	}
	return nil
}

// Disconnect tells the client why the session ends, when code is not 0
// (Set Error Info PDU), and disconnects it.
func (c *Conn) Disconnect(code uint32) {
	if code != 0 {
		o := w{}
		o.u32(code)
		_ = c.sendIO(shareData(data2SetErrorInfo, o.b))
	}
	_ = c.write(tpktData([]byte{0x21, 0x80})) // disconnectProviderUltimatum, rn-user-requested
	_ = c.tc.Close()
}
