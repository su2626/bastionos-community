// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package losslimit keeps the control-plane loss limit a gateway heard
// from the control plane (ADR-0047): how long an open connection survives
// while its heartbeats go unanswered. The installation setting comes with
// every heartbeat answer; the gateway keeps the last value it heard, since
// the value matters precisely while the control plane is out of reach.
// Until it hears one, its own BASTION_*_CONTROLPLANE_LOSS_LIMIT applies.
package losslimit

import (
	"sync/atomic"
	"time"
)

// Bounds of a limit, in seconds; 0 never ends a connection.
const (
	Min = 30
	Max = 86400
	// Own, in a heartbeat answer, sends the gateway back to its own
	// setting: the installation no longer sets one.
	Own = -1
)

// Heard is the last limit heard from the control plane. The zero value
// has heard none.
type Heard struct {
	// v is the limit in seconds plus one, 0 when none was heard.
	v atomic.Int64
}

// Set records the limit of a heartbeat answer. Own forgets the one heard.
// A nil or out-of-bounds value is ignored and reported false: an answer
// without a limit (the control plane could not tell, or is older) leaves
// the last one heard.
func (h *Heard) Set(seconds *int) bool {
	if h == nil || seconds == nil {
		return false
	}
	switch v := *seconds; {
	case v == Own:
		h.v.Store(0)
	case v == 0 || (v >= Min && v <= Max):
		h.v.Store(int64(v) + 1)
	default:
		return false
	}
	return true
}

// Or returns the limit heard, or fallback when none was.
func (h *Heard) Or(fallback time.Duration) time.Duration {
	if h == nil {
		return fallback
	}
	v := h.v.Load()
	if v == 0 {
		return fallback
	}
	return time.Duration(v-1) * time.Second
}
