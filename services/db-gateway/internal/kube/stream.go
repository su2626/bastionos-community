// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

// The streams of exec and attach (ADR-0084). What a container prints
// crosses a WebSocket of one of the channel protocols of Kubernetes
// (v1 to v5.channel.k8s.io): each message starts with its channel, 1 and
// 2 for what the container prints, 4 for the size of the user's terminal.
// When streams are recorded, the gateway reads those messages on their
// way to the user and records them as a terminal, one recording per
// stream; the bytes themselves cross unchanged. A stream it cannot read
// (SPDY, base64 protocols, compressed frames) is refused, and a stream
// whose recording fails is cut.

// Recorder records streams (sessionrec.Recorder).
type Recorder interface {
	Begin(ctx context.Context, org, connection string, channel int, kind string) (StreamRecording, error)
}

// StreamRecording is the recording of one stream.
type StreamRecording interface {
	Size(cols, rows int)
	Start(command string) error
	Output(p []byte) error
	Resize(cols, rows int) error
	Finish()
}

// maxStreams is the most streams recorded on one connection: the control
// plane numbers recordings up to 10000.
const maxStreams = 10000

// What clients are told of a stream that cannot be recorded.
const (
	msgStreamProtocol = "BastionOS records exec and attach: use kubectl 1.30 or later, which speaks WebSocket (v5.channel.k8s.io)."
	msgStreamLimit    = "This BastionOS connection has recorded as many streams as it can: get a new kubeconfig token or wait for the connection to close."
)

// channelProtocols are the WebSocket subprotocols the gateway can read:
// binary messages, the channel in their first byte.
var channelProtocols = map[string]bool{
	"channel.k8s.io":    true,
	"v2.channel.k8s.io": true,
	"v3.channel.k8s.io": true,
	"v4.channel.k8s.io": true,
	"v5.channel.k8s.io": true,
}

// streamOffer checks that a request upgrades to a WebSocket and keeps of
// its subprotocols those the gateway can read. False when none is left.
func streamOffer(h http.Header) bool {
	if !headerHas(h, "Connection", "upgrade") || !headerHas(h, "Upgrade", "websocket") {
		return false
	}
	var keep []string
	for _, v := range h.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); channelProtocols[p] {
				keep = append(keep, p)
			}
		}
	}
	if len(keep) == 0 {
		return false
	}
	h.Set("Sec-WebSocket-Protocol", strings.Join(keep, ", "))
	// Frames stay uncompressed: the gateway reads them as they pass.
	h.Del("Sec-WebSocket-Extensions")
	return true
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// tap is the recording of one stream, handed to the proxy with the
// request's context.
type tap struct {
	rec     StreamRecording
	command string

	mu      sync.Mutex
	started bool
	ended   bool
	err     error
}

// finish ends the recording once the stream is over; what still passes
// afterwards is cut.
func (t *tap) finish() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ended {
		t.ended = true
		t.rec.Finish()
	}
}

var errStreamEnded = errors.New("the stream's recording has ended")

type tapKey struct{}

// upgraded wraps the API server's side of an upgraded stream: what it
// sends is read for output, what the user sends for resizes. It refuses
// an answer the gateway cannot read.
func (t *tap) upgraded(resp *http.Response) error {
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil
	}
	if !channelProtocols[strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Protocol"))] || resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		return errors.New("the API server chose a stream protocol the gateway cannot record")
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return errors.New("upgraded stream without a connection")
	}
	resp.Body = &tappedConn{conn: conn, fromServer: &frames{t: t, out: true}, fromUser: &frames{t: t, masked: true}}
	return nil
}

// output records what the container printed.
func (t *tap) output(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return errStreamEnded
	}
	if t.err != nil {
		return t.err
	}
	if !t.started {
		if t.err = t.rec.Start(t.command); t.err != nil {
			return t.err
		}
		t.started = true
	}
	t.err = t.rec.Output(p)
	return t.err
}

// resize records the user's terminal size.
func (t *tap) resize(cols, rows int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return errStreamEnded
	}
	if t.err != nil {
		return t.err
	}
	if !t.started {
		t.rec.Size(cols, rows)
		return nil
	}
	t.err = t.rec.Resize(cols, rows)
	return t.err
}

// tappedConn is the API server's side of a stream, read as it passes.
type tappedConn struct {
	conn                 io.ReadWriteCloser
	fromServer, fromUser *frames
}

func (c *tappedConn) Read(p []byte) (int, error) {
	n, err := c.conn.Read(p)
	if n > 0 {
		if ferr := c.fromServer.feed(p[:n]); ferr != nil {
			_ = c.conn.Close()
			return 0, ferr
		}
	}
	return n, err
}

func (c *tappedConn) Write(p []byte) (int, error) {
	if err := c.fromUser.feed(p); err != nil {
		_ = c.conn.Close()
		return 0, err
	}
	return c.conn.Write(p)
}

func (c *tappedConn) Close() error { return c.conn.Close() }

// Channels of the channel protocols.
const (
	chanStdout = 1
	chanStderr = 2
	chanResize = 4
)

// maxResize bounds a resize message.
const maxResize = 1024

// frames reads the WebSocket frames of one direction as they pass (RFC
// 6455), in whatever pieces they come.
type frames struct {
	t      *tap
	out    bool // the API server's direction: output is recorded
	masked bool // the user's direction: frames are masked

	head    []byte // header bytes of the frame being read
	need    int    // header bytes still expected
	length  uint64 // payload bytes left in the frame
	mask    [4]byte
	maskAt  int
	control bool // a control frame: its payload is skipped
	fin     bool // the last frame of its message
	// The message being read: its channel once its first byte is seen.
	inMessage  bool
	channel    int
	resizeBody []byte
}

var errFrame = errors.New("a stream frame the gateway cannot read")

func (f *frames) feed(p []byte) error {
	for len(p) > 0 {
		if f.length == 0 && f.need == 0 && len(f.head) == 0 {
			f.need = 2
		}
		if f.need > 0 {
			take := min(f.need, len(p))
			f.head = append(f.head, p[:take]...)
			f.need -= take
			p = p[take:]
			if f.need > 0 {
				return nil
			}
			if err := f.header(); err != nil {
				return err
			}
			if f.need > 0 || f.length > 0 {
				continue
			}
			// An empty frame.
			if err := f.frameEnd(); err != nil {
				return err
			}
			continue
		}
		take := len(p)
		if f.length < uint64(take) {
			take = int(f.length) // #nosec G115 -- below len(p)
		}
		if err := f.payload(p[:take]); err != nil {
			return err
		}
		f.length -= uint64(take)
		p = p[take:]
		if f.length == 0 {
			if err := f.frameEnd(); err != nil {
				return err
			}
		}
	}
	return nil
}

// header reads the header gathered so far, asking for more bytes when
// its lengths or mask follow.
func (f *frames) header() error {
	h := f.head
	if h[0]&0x70 != 0 {
		return errFrame // compressed or extended
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	if masked != f.masked {
		return errFrame
	}
	extra := 0
	switch h[1] & 0x7f {
	case 126:
		extra = 2
	case 127:
		extra = 8
	}
	if masked {
		extra += 4
	}
	if len(h) < 2+extra {
		f.need = 2 + extra - len(h)
		return nil
	}
	var length uint64
	rest := h[2:]
	switch h[1] & 0x7f {
	case 126:
		length, rest = uint64(binary.BigEndian.Uint16(rest)), rest[2:]
	case 127:
		length, rest = binary.BigEndian.Uint64(rest), rest[8:]
	default:
		length = uint64(h[1] & 0x7f)
	}
	if masked {
		copy(f.mask[:], rest)
	}
	switch {
	case op >= 0x8:
		f.control = true
	case op == 0x1 || op == 0x2:
		if f.inMessage {
			return errFrame
		}
		f.control, f.inMessage, f.channel = false, true, -1
	case op == 0x0:
		if !f.inMessage {
			return errFrame
		}
		f.control = false
	default:
		return errFrame
	}
	f.fin = h[0]&0x80 != 0
	f.length, f.maskAt, f.head = length, 0, f.head[:0]
	return nil
}

func (f *frames) payload(p []byte) error {
	if f.control {
		return nil
	}
	b := p
	if f.masked {
		b = make([]byte, len(p))
		for i := range p {
			b[i] = p[i] ^ f.mask[(f.maskAt+i)%4]
		}
		f.maskAt += len(p)
	}
	if f.channel < 0 {
		f.channel = int(b[0])
		b = b[1:]
	}
	switch {
	case f.out && (f.channel == chanStdout || f.channel == chanStderr):
		if len(b) > 0 {
			return f.t.output(b)
		}
	case !f.out && f.channel == chanResize:
		if len(f.resizeBody)+len(b) > maxResize {
			return errFrame
		}
		f.resizeBody = append(f.resizeBody, b...)
	}
	return nil
}

// frameEnd ends a frame, and its message with the last frame.
func (f *frames) frameEnd() error {
	if f.control || !f.fin {
		return nil
	}
	f.inMessage = false
	if f.channel == chanResize && !f.out {
		var size struct{ Width, Height int }
		body := f.resizeBody
		f.resizeBody = f.resizeBody[:0]
		if json.Unmarshal(body, &size) == nil && size.Width > 0 && size.Height > 0 {
			return f.t.resize(min(size.Width, 10000), min(size.Height, 10000))
		}
	}
	return nil
}
