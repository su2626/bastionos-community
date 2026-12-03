// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package losslimit

import (
	"testing"
	"time"
)

func TestHeard(t *testing.T) {
	var h Heard
	if got := h.Or(15 * time.Minute); got != 15*time.Minute {
		t.Fatalf("nothing heard: %v", got)
	}
	p := func(v int) *int { return &v }
	for _, bad := range []*int{nil, p(-2), p(29), p(86401)} {
		if h.Set(bad) {
			t.Fatalf("accepted %v", bad)
		}
	}
	if !h.Set(p(60)) || h.Or(time.Hour) != time.Minute {
		t.Fatalf("60 s not kept: %v", h.Or(time.Hour))
	}
	// An answer without a limit keeps the last one heard.
	h.Set(nil)
	if h.Or(time.Hour) != time.Minute {
		t.Fatal("lost the last value")
	}
	// 0 never ends a connection.
	if !h.Set(p(0)) || h.Or(time.Hour) != 0 {
		t.Fatalf("0 not kept: %v", h.Or(time.Hour))
	}
	// The installation no longer sets one: back to the gateway's own.
	if !h.Set(p(Own)) || h.Or(time.Hour) != time.Hour {
		t.Fatalf("Own not applied: %v", h.Or(time.Hour))
	}
	var none *Heard
	if none.Or(time.Second) != time.Second {
		t.Fatal("nil Heard")
	}
}
