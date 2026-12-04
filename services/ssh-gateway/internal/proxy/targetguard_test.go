// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// A target the guard refuses (ADR-0119) fails with its own reason and a
// message for the user, on a direct connection; the default dialer is the
// guarded one.
func TestDialTargetRefusedAddress(t *testing.T) {
	s := &Server{}
	for _, addr := range []string{"169.254.169.254", "0.0.0.0", "::", "fe80::1", "224.0.0.1", "::ffff:169.254.169.254"} {
		nc, jc, err := s.dialTarget(context.Background(), Grant{Address: addr, Port: 80})
		if nc != nil {
			_ = nc.Close()
		}
		if jc != nil {
			_ = jc.Close()
		}
		if !errors.Is(err, targetguard.ErrDenied) {
			t.Fatalf("dial %s: %v, want a refusal of the guard", addr, err)
		}
		reason, code, msg := connectFailure(err)
		if reason != targetguard.ReasonDenied || code != "TARGET_UNAVAILABLE" || msg != msgTargetAddress {
			t.Fatalf("connectFailure(%v) = %q %q %q", err, reason, code, msg)
		}
	}
	// Another failure keeps its reason.
	if reason, _, _ := connectFailure(errors.New("connection refused")); reason != "target_unavailable" {
		t.Fatalf("reason = %q", reason)
	}
}
