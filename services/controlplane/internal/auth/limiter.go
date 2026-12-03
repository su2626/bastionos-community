// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"sync"
	"time"
)

// limiter is a fixed-window counter of attempts per key (client address).
// It is per replica: a shared limit needs Valkey (ADR-0009). An attempt
// is counted when it starts, so that attempts made at once are bounded
// too, and given back when it succeeds (refund): many users behind one
// address who sign in at the same moment are not held back, while
// guesses still are.
//
// A refund gives back only what was charged in the window it falls in:
// the attempt that succeeded, when its window is still the current one,
// and the earlier steps of its sign-in (a single sign-on's start, a
// security key's challenge) only as far as the current window holds steps
// marked as awaiting their end (pend). A failure is never given back.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	counts map[string]*window
}

type window struct {
	start time.Time
	n     int
	// pending counts the attempts of this window that are steps awaiting
	// the end of their sign-in (pending <= n).
	pending int
}

// maxKeys bounds memory under address spraying; when reached, expired
// windows are dropped, and if none is, the map is reset.
const maxKeys = 100_000

func newLimiter(maxAttempts int, w time.Duration) *limiter {
	return &limiter{max: maxAttempts, window: w, counts: map[string]*window{}}
}

// allow charges an attempt of key and reports whether it is within the
// limit; charged is the start of the window it was charged in.
func (l *limiter) allow(key string, now time.Time) (charged time.Time, ok bool) {
	if l.max <= 0 {
		return time.Time{}, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.counts[key]
	if w == nil || now.Sub(w.start) >= l.window {
		if w == nil && len(l.counts) >= maxKeys {
			l.evict(now)
		}
		w = &window{start: now}
		l.counts[key] = w
	}
	w.n++
	return w.start, w.n <= l.max
}

func (l *limiter) evict(now time.Time) {
	for k, w := range l.counts {
		if now.Sub(w.start) >= l.window {
			delete(l.counts, k)
		}
	}
	if len(l.counts) >= maxKeys {
		l.counts = map[string]*window{}
	}
}

// current returns key's window when charged is its start.
func (l *limiter) current(key string, charged time.Time, now time.Time) *window {
	w := l.counts[key]
	if w == nil || !w.start.Equal(charged) || now.Sub(w.start) >= l.window {
		return nil
	}
	return w
}

// pend marks the attempt charged at charged as a step that a later
// attempt ends (a sign-in's start).
func (l *limiter) pend(key string, charged time.Time, now time.Time) {
	if l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.current(key, charged, now); w != nil && w.pending < w.n {
		w.pending++
	}
}

// refund gives back the attempt charged at charged, when its window is
// still the current one, and up to steps attempts of that window marked as
// pending: the earlier steps of the sign-in that succeeded. Steps charged
// in an earlier window are gone with it; nothing else is given back.
func (l *limiter) refund(key string, charged time.Time, steps int, now time.Time) {
	if l.max <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.current(key, charged, now)
	if w == nil {
		return
	}
	if w.n > w.pending {
		w.n--
	}
	k := min(max(steps, 0), w.pending)
	w.n -= k
	w.pending -= k
}
