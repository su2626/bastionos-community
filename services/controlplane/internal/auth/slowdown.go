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
const (
	slowdownForget = time.Hour
	slowdownKeys   = 100_000
)

type slowEntry struct {
	n    int
	last time.Time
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
	if e != nil && now.Sub(e.last) >= slowdownForget {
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

// reset forgets the failures under key after a successful sign-in.
func (d *slowdown) reset(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, key)
}

func (d *slowdown) sweep(now time.Time) {
	for k, e := range d.m {
		if now.Sub(e.last) >= slowdownForget {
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
