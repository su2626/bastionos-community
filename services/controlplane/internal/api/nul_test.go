// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHasNUL(t *testing.T) {
	for _, c := range []struct {
		target, ctype, body string
		want                bool
	}{
		{"/x?q=a%00b", "", "", true},
		{"/x?q=a", "", "", false},
		{"/x", "application/json", `{"d":"a\u0000b"}`, true},
		{"/x", "application/json; charset=utf-8", "{\"d\":\"a\x00\"}", true},
		{"/x", "application/json", `{"d":"a\\u0000b"}`, false},
		{"/x", "application/json", `{"d":"a\\\u0000b"}`, true},
		{"/x", "application/merge-patch+json", `{"d":"\u0000"}`, true},
		{"/x", "application/json", `{"d":"\u00001"}`, true},
		{"/x", "application/json", `{"d":"u0000"}`, false},
		{"/x", "text/plain", "a\x00", false},
	} {
		r := httptest.NewRequest(http.MethodPost, c.target, strings.NewReader(c.body))
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		got, err := hasNUL(r)
		if err != nil || got != c.want {
			t.Errorf("%s %q: %v %v", c.target, c.body, got, err)
		}
		if c.body != "" {
			b := make([]byte, len(c.body)+1)
			if n, _ := r.Body.Read(b); n != len(c.body) {
				t.Errorf("%q: body not put back (%d bytes)", c.body, n)
			}
		}
	}
}
