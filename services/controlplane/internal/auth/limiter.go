// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// limiterKey is the key a client address is limited under: the address
// itself for IPv4, its /64 for IPv6. A single IPv6 client holds a /64 at
// least and picks its addresses in it at will, so a key per address would
// never hold it back. An address that does not parse is its own key.
func limiterKey(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if addr = addr.Unmap().WithZone(""); addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// coarseKey is the wider network a limiter key falls in: the /24 of an
// IPv4 address, the /48 of an IPv6 /64. It is what a new client is
// limited under while the table is saturated (see allow); a key that is
// not an address has none ("").
func coarseKey(key string) string {
	addr, err := netip.ParseAddr(key)
	if err != nil {
		prefix, perr := netip.ParsePrefix(key)
		if perr != nil {
			return ""
		}
		addr = prefix.Addr()
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked().String()
}

// limiter is a fixed-window counter of attempts per key (a client address
// or its IPv6 /64, see limiterKey).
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
	// coarse and global count the new clients of a saturated table, by
	// wider network and all together (see allow).
	coarse map[string]*window
	global window
}

type window struct {
	start time.Time
	n     int
	// pending counts the attempts of this window that are steps awaiting
	// the end of their sign-in (pending <= n).
	pending int
}

// maxKeys bounds memory under address spraying; when reached, expired
// windows are dropped, then the ones with the fewest attempts (evict). A
// window at the limit is never dropped before it expires.
const maxKeys = 100_000

// While the table is saturated, a new client is limited with its network
// (coarseKey) at coarseFactor times the limit, in a table of at most
// maxCoarseKeys networks; past that, all new clients share globalFactor
// times the limit. Guessing stays bounded and sign-ins still proceed.
const (
	maxCoarseKeys = 4096
	coarseFactor  = 20
	globalFactor  = 1000
)

func newLimiter(maxAttempts int, w time.Duration) *limiter {
	return &limiter{
		max: maxAttempts, window: w,
		counts: map[string]*window{}, coarse: map[string]*window{},
	}
}

// allow charges an attempt of key and reports whether it is within the
// limit; charged is the start of the window it was charged in. When the
// table is full of windows at the limit (saturated), no limited client is
// forgotten and a new key is not refused outright either, which would
// let a spray of addresses lock every new client out: it is counted with
// its network instead (allowSaturated), and charged is zero, so that
// attempt is never given back. Keys in the table keep their counters.
func (l *limiter) allow(key string, now time.Time) (charged time.Time, ok bool) {
	if l.max <= 0 {
		return time.Time{}, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.counts[key]
	if w == nil || now.Sub(w.start) >= l.window {
		if w == nil && len(l.counts) >= maxKeys && !l.evict(now) {
			return time.Time{}, l.allowSaturated(key, now)
		}
		w = &window{start: now}
		l.counts[key] = w
	}
	w.n++
	return w.start, w.n <= l.max
}

// allowSaturated counts an attempt of a key that has no room in the
// table: against its network's window, or against the window all new
// clients share when the key has no network or the networks' table is
// full too.
func (l *limiter) allowSaturated(key string, now time.Time) bool {
	w, limit := &l.global, l.max*globalFactor
	if ck := coarseKey(key); ck != "" {
		if l.coarse[ck] == nil && len(l.coarse) >= maxCoarseKeys {
			for k, c := range l.coarse {
				if now.Sub(c.start) >= l.window {
					delete(l.coarse, k)
				}
			}
		}
		if c := l.coarse[ck]; c != nil || len(l.coarse) < maxCoarseKeys {
			if c == nil {
				c = &window{start: now}
				l.coarse[ck] = c
			}
			w, limit = c, l.max*coarseFactor
		}
	}
	if now.Sub(w.start) >= l.window {
		*w = window{start: now}
	}
	w.n++
	return w.n <= limit
}

// evict makes room and reports whether it could. Expired windows go
// first. If none has expired, up to a quarter of the table goes, the
// windows with the fewest attempts first and, among equals, the oldest.
// A window at the limit stays until it expires: a client that is being
// held back cannot spray addresses to have its own counter dropped, and
// when every window left is at the limit there is no room (false).
func (l *limiter) evict(now time.Time) bool {
	for k, w := range l.counts {
		if now.Sub(w.start) >= l.window {
			delete(l.counts, k)
		}
	}
	if len(l.counts) < maxKeys {
		return true
	}
	type entry struct {
		key string
		w   *window
	}
	open := make([]entry, 0, len(l.counts))
	for k, w := range l.counts {
		if w.n < l.max {
			open = append(open, entry{k, w})
		}
	}
	if len(open) == 0 {
		return false
	}
	slices.SortFunc(open, func(a, b entry) int {
		if c := cmp.Compare(a.w.n, b.w.n); c != 0 {
			return c
		}
		if c := a.w.start.Compare(b.w.start); c != 0 {
			return c
		}
		return cmp.Compare(a.key, b.key)
	})
	for _, e := range open[:min(len(open), max(maxKeys/4, 1))] {
		delete(l.counts, e.key)
	}
	return true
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
