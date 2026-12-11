// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"fmt"
	"testing"
)

func TestWebRefusalFrozen(t *testing.T) {
	asset := fmt.Errorf("authorize: %w", &APIError{Status: 403, Code: "ACCESS_DENIED", Reason: "asset_frozen"})
	if code, msg := webRefusal(asset); code != "ASSET_FROZEN" || msg != msgAssetFrozen {
		t.Fatalf("frozen asset: %s %q", code, msg)
	}
	// A frozen user is not told why: it may be the suspect.
	user := &APIError{Status: 403, Code: "ACCESS_DENIED", Reason: "frozen"}
	if code, msg := webRefusal(user); code != "ACCESS_DENIED" || msg != msgDenied {
		t.Fatalf("frozen user: %s %q", code, msg)
	}
}
