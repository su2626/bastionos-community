// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//go:build !devlicense

package license

import "time"

// DevRootTrusted reports whether this build trusts the development root.
const DevRootTrusted = false

// DevDocuments is only available in a development build.
func DevDocuments(time.Time, string, Edition) (doc, registry []byte, err error) {
	return nil, nil, ErrNoDevRoot
}
