// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"testing"
	"time"
)

// The control plane never gives a connection up before its gateway would
// (ADR-0047).
func TestLostAfterWith(t *testing.T) {
	p := func(v int) *int { return &v }
	for _, tc := range []struct {
		lostAfter time.Duration
		limit     *int
		want      time.Duration
	}{
		{16 * time.Minute, nil, 16 * time.Minute},
		{16 * time.Minute, p(60), 16 * time.Minute},
		{16 * time.Minute, p(900), 16 * time.Minute},
		{16 * time.Minute, p(3600), 61 * time.Minute},
		{16 * time.Minute, p(0), 0},
	} {
		if got := LostAfterWith(tc.lostAfter, tc.limit); got != tc.want {
			t.Errorf("LostAfterWith(%v, %v) = %v, want %v", tc.lostAfter, tc.limit, got, tc.want)
		}
	}
}
