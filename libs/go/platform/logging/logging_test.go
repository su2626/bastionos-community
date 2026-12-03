// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package logging

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestJSONLoggerIncludesServiceAndRespectsLevel(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "controlplane", "warn", "json")
	l.Info("hidden")
	l.Warn("shown", "k", "v")
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("not one JSON record: %q", buf.String())
	}
	if rec["service"] != "controlplane" || rec["msg"] != "shown" || rec["k"] != "v" {
		t.Fatalf("record: %v", rec)
	}
}
