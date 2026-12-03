// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package smsalert

import "testing"

func TestValidPhone(t *testing.T) {
	for p, ok := range map[string]bool{"+41791234567": true, "+33612345678": true, "+1555123": true, "0791234567": false,
		"+0791234567": false, "+41 79 123 45 67": false, "+4179123456789012": false, "": false} {
		if ValidPhone(p) != ok {
			t.Errorf("%q: %v", p, !ok)
		}
	}
}

func TestMask(t *testing.T) {
	for in, want := range map[string]string{"+41791234567": "+4179*****67", "+1555123": "+1555*23", "+1": "***"} {
		if got := Mask(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestTriggers(t *testing.T) {
	if !ValidTrigger(TriggerPanic) || ValidTrigger("test") || len(Triggers()) != 6 {
		t.Fatal(Triggers())
	}
}
