// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package branding

import "testing"

func TestSafeSVGByteOrderMark(t *testing.T) {
	svg := `<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>`
	if !safeSVG([]byte("\xef\xbb\xbf" + svg)) {
		t.Error("an SVG saved with a UTF-8 byte-order mark is refused")
	}
	if safeSVG([]byte("\xef\xbb\xbf\xef\xbb\xbf" + svg)) {
		t.Error("text before the root is accepted")
	}
}
