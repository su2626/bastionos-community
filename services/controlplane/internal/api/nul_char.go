// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"strings"
)

// hasNUL reports whether a request carries a NUL character in its query
// or, for a JSON body, in a string. PostgreSQL refuses NUL in text, so
// such a request would fail late with an internal error; it is refused
// as invalid instead. The body is read (it is already bounded by
// MaxBodyBytes) and put back.
func hasNUL(r *http.Request) (bool, error) {
	if strings.Contains(r.URL.RawQuery, "%00") || strings.ContainsRune(r.URL.Path, 0) {
		return true, nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		return false, nil
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" && !strings.HasSuffix(mt, "+json") {
		return false, nil
	}
	b, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	return jsonHasNUL(b), nil
}

// jsonHasNUL finds a raw NUL byte or the escape \u0000 (an escape: an odd
// number of backslashes before it).
func jsonHasNUL(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(`u0000`))
		if j < 0 {
			return false
		}
		k := i + j
		n := 0
		for p := k - 1; p >= 0 && b[p] == '\\'; p-- {
			n++
		}
		if n%2 == 1 {
			return true
		}
		i = k + 1
	}
}
