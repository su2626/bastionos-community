// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rdpsrv

import (
	"encoding/binary"
	"strings"
)

// Static virtual channels ([MS-RDPBCGR] 2.2.6.1, 3.1.5.2). The gateway
// speaks the protocols of the channels it opens (the clipboard, drives:
// ADR-0135) on messages: what the client sends in chunks is put together
// before it is returned, and what is sent is cut in chunks.

// Channel PDU header flags (2.2.6.1.1).
const (
	channelFirst        = 0x00000001
	channelLast         = 0x00000002
	channelShowProtocol = 0x00000010
	channelCompressed   = 0x00200000
)

const (
	// chunkSize is the chunk length the server announced (Virtual Channel
	// capability) and uses itself.
	chunkSize = 1600
	// MaxChannelMessage bounds a message of the client put together.
	MaxChannelMessage = 4 << 20
)

// channelIndex returns the index of the channel name the client asked for.
func (c *Conn) channelIndex(name string) int {
	for i, n := range c.Info.Channels {
		if strings.EqualFold(n, name) {
			return i
		}
	}
	return -1
}

// HasChannel reports whether the client joined the static channel name
// (cliprdr, rdpdr…).
func (c *Conn) HasChannel(name string) bool { return c.channelIndex(name) >= 0 }

// channelName is the name of the static channel of MCS ID ch, "" for
// another.
func (c *Conn) channelName(ch uint16) string {
	for i, id := range c.channels {
		if id == ch && i < len(c.Info.Channels) {
			return strings.ToLower(c.Info.Channels[i])
		}
	}
	return ""
}

// channelChunk takes one chunk of a static channel, and returns the
// message it completes, if any.
func (c *Conn) channelChunk(ch uint16, payload []byte) (string, []byte, error) {
	name := c.channelName(ch)
	if name == "" {
		return "", nil, nil // a channel the client did not join: dropped
	}
	r := buf{b: payload}
	total := int(r.u32())
	flags := r.u32()
	if r.err != nil {
		return "", nil, r.err
	}
	if flags&channelCompressed != 0 {
		return "", nil, protoErr("compressed data on channel %s", name)
	}
	if total > MaxChannelMessage {
		return "", nil, protoErr("channel %s message of %d bytes", name, total)
	}
	if c.partial == nil {
		c.partial = map[string][]byte{}
	}
	if flags&channelFirst != 0 {
		c.partial[name] = make([]byte, 0, min(total, 64<<10))
	} else if _, ok := c.partial[name]; !ok {
		return "", nil, nil // a chunk without its first: dropped
	}
	msg := append(c.partial[name], r.b...)
	if len(msg) > total {
		return "", nil, protoErr("channel %s chunks exceed their length", name)
	}
	if flags&channelLast == 0 {
		c.partial[name] = msg
		return "", nil, nil
	}
	delete(c.partial, name)
	return name, msg, nil
}

// SendChannel sends a message on the static channel name, in chunks.
func (c *Conn) SendChannel(name string, data []byte) error {
	i := c.channelIndex(name)
	if i < 0 || i >= len(c.channels) {
		return protoErr("channel %s not joined", name)
	}
	ch := c.channels[i]
	for off := 0; ; {
		n := min(chunkSize, len(data)-off)
		flags := uint32(0)
		if off == 0 {
			flags |= channelFirst
		}
		if off+n == len(data) {
			flags |= channelLast
		}
		o := w{}
		o.u8(0x68) // sendDataIndication
		o.u16be(userChannel - mcsBase)
		o.u16be(ch)
		o.u8(0x70)
		var hdr [8]byte
		binary.LittleEndian.PutUint32(hdr[:], uint32(len(data))) //nolint:gosec // bounded by MaxChannelMessage
		binary.LittleEndian.PutUint32(hdr[4:], flags)
		o.perLength(8 + n)
		o.bytes(hdr[:])
		o.bytes(data[off : off+n])
		if err := c.write(tpktData(o.b)); err != nil {
			return err
		}
		off += n
		if off >= len(data) {
			return nil
		}
	}
}
