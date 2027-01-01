// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// pointerPeriod is the least time between two recorded positions of a
// pointer that only moves: 25 a second is smooth enough to follow.
const pointerPeriod = 40 * time.Millisecond

// guacFrame follows where guacd is in its frames.
type guacFrame struct {
	// complete: nothing was drawn since the last sync.
	complete bool
	// at is the timestamp of the last sync, in guacd's milliseconds, 0
	// before the first.
	at int64
}

func (f *guacFrame) follow(in guac.Instruction) {
	switch in.Opcode {
	case "sync":
		if len(in.Args) > 0 {
			if at, err := strconv.ParseInt(in.Args[0], 10, 64); err == nil && at > 0 {
				f.complete, f.at = true, at
			}
		}
	case "clipboard", "blob", "end", "ack", "nop", "name", "msg", "mouse":
		// Not drawing by themselves: an image starts with img.
	default:
		f.complete = false
	}
}

// desktopRecording is the recording of a desktop: what guacd draws, and
// where the user's pointer is. guacd draws the pointer's shape but does not
// send its position to the user who moves it, whose client knows it, so
// without this a replay has its pointer in a corner. Neither the browser
// nor the native client is sent what is added here.
type desktopRecording struct {
	ChannelRecording
	now func() time.Time

	mu       sync.Mutex
	frame    guacFrame
	framed   time.Time // when the last sync was recorded
	last     [3]int    // x, y and buttons, as recorded
	recorded time.Time // when last was
	pending  *[3]int   // moved since, not recorded yet
	settle   *time.Timer
	finished bool
}

func recordDesktop(rec ChannelRecording) *desktopRecording {
	return &desktopRecording{ChannelRecording: rec, now: time.Now, last: [3]int{-1, -1, 0}}
}

// Frames records whole instructions of guacd; frame is where they end.
func (r *desktopRecording) Frames(out string, frame guacFrame) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.Output([]byte(out)); err != nil {
		return err
	}
	if frame.at != r.frame.at {
		r.framed = r.now()
	}
	r.frame = frame
	return r.flush()
}

// Pointer records the pointer of the mouse instructions among ins.
func (r *desktopRecording) Pointer(ins ...guac.Instruction) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, in := range ins {
		if in.Opcode != "mouse" || len(in.Args) < 3 {
			continue
		}
		var p [3]int
		ok := true
		for i := range p {
			n, err := strconv.Atoi(in.Args[i])
			ok = ok && err == nil
			p[i] = min(max(n, 0), maxDesktopPixels)
		}
		if !ok {
			continue
		}
		if r.pending == nil && p == r.last {
			continue
		}
		pressed := p[2] != r.last[2]
		r.pending = &p
		// A click is recorded where it happens, whatever the pace.
		if pressed || r.now().Sub(r.recorded) >= pointerPeriod {
			if err := r.flush(); err != nil {
				return err
			}
		} else if r.settle == nil {
			// Where the pointer stops is recorded too.
			r.settle = time.AfterFunc(pointerPeriod, func() {
				r.mu.Lock()
				defer r.mu.Unlock()
				r.settle = nil
				_ = r.flush() // an error stays with the recording: the next write returns it
			})
		}
	}
	return nil
}

// flush records the pending position; mu held. Players show a frame at its
// sync, and guacd sends none while nothing is drawn: a pointer moving over
// a still desktop gets syncs of its own, never within a frame of guacd's.
func (r *desktopRecording) flush() error {
	if r.pending == nil || r.frame.at == 0 || r.finished {
		return nil
	}
	now := r.now()
	at := strconv.FormatInt(r.frame.at+max(now.Sub(r.framed).Milliseconds(), 0), 10)
	p := *r.pending
	var b strings.Builder
	guac.New("mouse", strconv.Itoa(p[0]), strconv.Itoa(p[1]), strconv.Itoa(p[2]), at).AppendTo(&b)
	if r.frame.complete {
		guac.New("sync", at, "1").AppendTo(&b)
	}
	r.last, r.recorded, r.pending = p, now, nil
	return r.Output([]byte(b.String()))
}

// Finish records the last position, then ends the recording.
func (r *desktopRecording) Finish() {
	r.mu.Lock()
	_ = r.flush() // an error stays with the recording, which reports it
	r.finished = true
	r.mu.Unlock()
	r.ChannelRecording.Finish()
}
