// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 Lefeuvre IT Systems

package audit

import "time"

// SetNow sets the clock of c, for tests.
func SetNow(c *Checkpointer, now func() time.Time) { c.now = now }

// SetClock sets the time events are recorded at, for tests; reset sets
// it back.
func SetClock(f func() time.Time) (reset func()) {
	now = f
	return func() { now = time.Now }
}
