// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// textRecording keeps what is recorded.
type textRecording struct {
	ChannelRecording
	mu       sync.Mutex
	out      strings.Builder
	finished bool
}

func (r *textRecording) Output(p []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.out.Write(p)
	return nil
}

func (r *textRecording) Finish() { r.finished = true }

// take returns what was recorded since the last call.
func (r *textRecording) take() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.out.String()
	r.out.Reset()
	return s
}

func TestPointerRecorded(t *testing.T) {
	dst := &textRecording{}
	r := recordDesktop(dst)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	var frame guacFrame
	draw := func(s string) {
		t.Helper()
		ins, err := guac.ParseAll(s, guacdLimits)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range ins {
			frame.follow(in)
		}
		if err := r.Frames(s, frame); err != nil {
			t.Fatal(err)
		}
	}
	move := func(x, y, buttons string) {
		t.Helper()
		if err := r.Pointer(guac.New("key", "65", "1"), guac.New("mouse", x, y, buttons)); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what, s string) {
		t.Helper()
		if got := dst.take(); got != s {
			t.Fatalf("%s: recorded %q, want %q", what, got, s)
		}
	}
	move("5", "6", "0")
	want("before the first frame", "")
	draw("4.sync,4.1000;")
	want("the first frame", "4.sync,4.1000;5.mouse,1.5,1.6,1.0,4.1000;4.sync,4.1000,1.1;")

	now = now.Add(100 * time.Millisecond)
	move("7", "8", "0")
	want("a still desktop", "5.mouse,1.7,1.8,1.0,4.1100;4.sync,4.1100,1.1;")
	move("7", "8", "0")
	want("no move", "")

	// A click is recorded at once, where it happens.
	now = now.Add(time.Millisecond)
	move("9", "9", "1")
	want("a click", "5.mouse,1.9,1.9,1.1,4.1101;4.sync,4.1101,1.1;")

	// Within a frame of guacd's, no sync shows it half drawn.
	now = now.Add(time.Second)
	draw("5.cfill,2.14,1.0,1.1,1.1,1.1,3.255;")
	dst.take()
	move("10", "10", "1")
	want("within a frame", "5.mouse,2.10,2.10,1.1,4.2101;")

	// Moves closer than the pace: the last one is recorded once settled.
	draw("4.sync,4.2200;")
	dst.take()
	move("11", "11", "1")
	move("12", "99999", "1")
	want("too close", "")
	deadline := time.Now().Add(5 * time.Second)
	got := ""
	for got == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		got = dst.take()
	}
	if got != "5.mouse,2.12,4.8192,1.1,4.2200;4.sync,4.2200,1.1;" {
		t.Fatalf("settled: %q", got)
	}

	move("13", "13", "1")
	r.Finish()
	want("the end", "5.mouse,2.13,2.13,1.1,4.2200;4.sync,4.2200,1.1;")
	now = now.Add(time.Second)
	move("14", "14", "0")
	if got := dst.take(); got != "" || !dst.finished {
		t.Fatalf("after the end: %q, finished %v", got, dst.finished)
	}
}
