// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"fmt"
	"testing"
)

func TestDenied(t *testing.T) {
	frozen := fmt.Errorf("decide: %w", &APIError{Status: 403, Code: "ACCESS_DENIED", Reason: ReasonAssetFrozen})
	if got := Denied(frozen, "Access denied by BastionOS."); got != MsgAssetFrozen {
		t.Fatalf("frozen asset: %q", got)
	}
	// Any other refusal, a frozen user included, says nothing of the cause.
	for _, err := range []error{
		&APIError{Status: 403, Code: "ACCESS_DENIED", Reason: "frozen"},
		&APIError{Status: 403, Code: "ACCESS_DENIED", Reason: "no_matching_policy"},
		&APIError{Status: 404, Code: "TARGET_NOT_FOUND", Reason: ReasonAssetFrozen},
		fmt.Errorf("plain"),
	} {
		if got := Denied(err, "Access denied by BastionOS."); got != "Access denied by BastionOS." {
			t.Fatalf("%v: %q", err, got)
		}
	}
}
