// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Each failed password login of a username makes its next refusal slower
// (finding B1 of 2026-12-10): Config.FailureDelay more per failure, up to
// Config.FailureDelayMax. It replaces the account lockout: no number of
// failures locks an account (recette of 2026-12-10). The count is kept by
// username, whether or not the account exists, so the delay tells nothing
// about it; it ends with a successful login or after slowdownForget
// without failure. Wrong second-factor codes are counted the same way, by
// user (codeKey). It is per replica, like the address limit, and holds no
// lock while it waits.
//
// From Config.BlockAfter failures of a username on, whatever the client
// addresses (pentest of 2026-12-21, finding F1), each failure also
// refuses the username's next attempts for a while: Config.BlockFor,
// doubled by each further failure, at most Config.BlockForMax. A refused
// attempt is answered at once, checks no password and counts nothing, so
// that it cannot lengthen the wait: guessing a password, from as many
// addresses as one likes, is held to about one try per BlockForMax. The
// account itself is never locked: the wait ends by itself, and sign-in by
// security key or single sign-on is not held. A password set after the
// last failure (an administrator's reset, controlplane admin set-password)
// ends the wait. Wrong second-factor codes are held the same way, by user
// (Service.BeginCode).
const (
	slowdownForget = time.Hour
	slowdownKeys   = 100_000
)

type slowEntry struct {
	n     int
	busy  int // attempts being checked now (admit)
	last  time.Time
	until time.Time // attempts refused before (block)
	told  bool      // the current wait is in the audit trail (tell)
}

// slowdown counts recent failures per username. The zero value is ready.
type slowdown struct {
	mu sync.Mutex
	m  map[string]*slowEntry
}

// passwordKey is the slowdown key of the failed logins of a username, as
// typed; codeKey is that of the wrong second-factor codes of a user. Their
// prefixes keep a typed username from counting against a user's codes.
func passwordKey(username string) string {
	return "password:" + strings.ToLower(strings.TrimSpace(username))
}

func codeKey(user uuid.UUID) string { return "code:" + user.String() }

// fail counts a failure under key (passwordKey, codeKey) and returns how
// long its refusal waits: step per failure counted, at most max.
func (d *slowdown) fail(key string, now time.Time, step, max time.Duration) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]*slowEntry{}
	}
	e := d.m[key]
	if e != nil && e.busy == 0 && now.Sub(e.last) >= slowdownForget {
		e = nil
	}
	if e == nil {
		if len(d.m) >= slowdownKeys {
			d.sweep(now)
		}
		if len(d.m) >= slowdownKeys {
			// Full of recent failures: count this one without keeping it.
			return step
		}
		e = &slowEntry{}
		d.m[key] = e
	}
	e.n++
	e.last = now
	return min(time.Duration(e.n)*step, max)
}

// block refuses key's attempts for a while once it counts after failures
// or more: base for the after-th, doubled by each further one, at most
// max. after 0 never blocks.
func (d *slowdown) block(key string, now time.Time, after int, base, max time.Duration) {
	if after <= 0 || base <= 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.m[key]
	if e == nil || e.n < after {
		return
	}
	// Doubled one failure at a time, so that it never overflows.
	wait := min(base, max)
	for k := e.n - after; k > 0 && wait < max; k-- {
		wait = min(2*wait, max)
	}
	e.until, e.told = now.Add(wait), false
}

// tell reports whether key's current wait is not in the audit trail yet,
// and marks it so.
func (d *slowdown) tell(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.m[key]
	if e == nil || e.told {
		return false
	}
	e.told = true
	return true
}

// blocked returns how long key's attempts are still refused (block), 0
// when they are not, and when the failure that refused them was.
func (d *slowdown) blocked(key string, now time.Time) (time.Duration, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.m[key]
	if e == nil || !now.Before(e.until) {
		return 0, time.Time{}
	}
	return e.until.Sub(now), e.last
}

// admit reports whether an attempt of key may be checked now, and holds its
// place until release: 0 when it may, otherwise how long it is refused.
// Attempts checked at the same moment count as if they had failed, so that
// sending many at once gives no more of them than one after the other:
// after failures at most before the wait, one at a time once it is over.
// after 0 always admits.
func (d *slowdown) admit(key string, now time.Time, after int) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]*slowEntry{}
	}
	e := d.m[key]
	if e != nil && e.busy == 0 && now.Sub(e.last) >= slowdownForget {
		e = nil
	}
	if e == nil {
		e = &slowEntry{last: now}
		d.m[key] = e
	}
	if after > 0 {
		if now.Before(e.until) {
			return e.until.Sub(now)
		}
		if e.busy > 0 && e.n+e.busy >= after {
			return time.Second
		}
	}
	e.busy++
	return 0
}

// release ends an attempt admitted by admit, once its failure is counted.
func (d *slowdown) release(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.m[key]
	if e == nil {
		return
	}
	if e.busy > 0 {
		e.busy--
	}
	if e.busy == 0 && e.n == 0 {
		delete(d.m, key)
	}
}

// reset forgets the failures under key after a successful sign-in.
func (d *slowdown) reset(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.m[key]; e != nil && e.busy > 0 {
		*e = slowEntry{busy: e.busy, last: e.last} // released later
		return
	}
	delete(d.m, key)
}

func (d *slowdown) sweep(now time.Time) {
	for k, e := range d.m {
		if e.busy == 0 && now.Sub(e.last) >= slowdownForget {
			delete(d.m, k)
		}
	}
}

// wait sleeps d, or less when ctx ends first.
func wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
