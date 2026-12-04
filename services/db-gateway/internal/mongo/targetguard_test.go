// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"context"
	"errors"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// The default dialer refuses what is never a target (ADR-0119), and the
// connection ends with the guard's reason.
func TestDialRefusedAddress(t *testing.T) {
	s := &Server{}
	for _, addr := range []string{"169.254.169.254:80", "0.0.0.0:6379", "[fe80::1]:5432", "[::ffff:169.254.169.254]:80"} {
		c, err := s.dial(context.Background(), "tcp", addr)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, targetguard.ErrDenied) {
			t.Fatalf("dial %s: %v, want a refusal of the guard", addr, err)
		}
		if got := targetguard.Reason(err, "server_unreachable"); got != targetguard.ReasonDenied {
			t.Fatalf("reason = %q", got)
		}
	}
}
