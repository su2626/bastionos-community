// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package cdp speaks the Chrome DevTools Protocol over the pipe Chromium
// opens with --remote-debugging-pipe (ADR-0125): JSON messages separated
// by a NUL byte, Chromium reading on its descriptor 3 and writing on its
// descriptor 4. No port is opened, so nothing in the container, a page
// included, can reach the browser's debugging interface.
package cdp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// maxMessage bounds one message from Chromium.
const maxMessage = 16 << 20

// Event is a CDP event, with the session it came from ("" for the
// browser).
type Event struct {
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId,omitempty"`
}

// Error is an error Chromium answered.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("cdp: %s (%d)", e.Message, e.Code) }

type message struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *Error          `json:"error,omitempty"`
}

type reply struct {
	result json.RawMessage
	err    error
}

// Conn is a CDP connection over a pipe.
type Conn struct {
	w       io.Writer
	wmu     sync.Mutex
	mu      sync.Mutex
	next    int64
	pending map[int64]chan reply
	closed  error
	// Events receives the events; it is closed when the pipe ends.
	Events chan Event
}

// ErrClosed means the pipe ended.
var ErrClosed = errors.New("cdp: connection closed")

// New reads r (Chromium's descriptor 4) and writes w (its descriptor 3).
func New(r io.Reader, w io.Writer) *Conn {
	c := &Conn{w: w, pending: map[int64]chan reply{}, Events: make(chan Event, 256)}
	go c.read(r)
	return c
}

func (c *Conn) read(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	defer func() {
		c.mu.Lock()
		if c.closed == nil {
			c.closed = ErrClosed
		}
		for id, ch := range c.pending {
			ch <- reply{err: c.closed}
			delete(c.pending, id)
		}
		c.mu.Unlock()
		close(c.Events)
	}()
	for {
		b, err := readMessage(br)
		if err != nil {
			return
		}
		var m message
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				if m.Error != nil {
					ch <- reply{err: m.Error}
				} else {
					ch <- reply{result: m.Result}
				}
			}
			continue
		}
		if m.Method != "" {
			select {
			case c.Events <- Event{Method: m.Method, Params: m.Params, SessionID: m.SessionID}:
			default: // a reader that does not keep up loses events, never blocks replies
			}
		}
	}
}

// readMessage reads up to the next NUL byte.
func readMessage(br *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		chunk, err := br.ReadSlice(0)
		if len(out)+len(chunk) > maxMessage {
			return nil, errors.New("cdp: message too large")
		}
		out = append(out, chunk...)
		if err == nil {
			return out[:len(out)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// Call sends method with params to session ("" for the browser) and
// decodes the result into out when it is not nil.
func (c *Conn) Call(ctx context.Context, session, method string, params, out any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	ch := make(chan reply, 1)
	c.mu.Lock()
	if c.closed != nil {
		c.mu.Unlock()
		return c.closed
	}
	c.next++
	id := c.next
	c.pending[id] = ch
	c.mu.Unlock()
	b, err := json.Marshal(message{ID: id, Method: method, Params: raw, SessionID: session})
	if err != nil {
		return err
	}
	c.wmu.Lock()
	_, err = c.w.Write(append(b, 0))
	c.wmu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return fmt.Errorf("cdp: write: %w", err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			return r.err
		}
		if out != nil && len(r.result) > 0 {
			return json.Unmarshal(r.result, out)
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}
