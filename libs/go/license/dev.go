// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import "errors"

// The development root (ADR-0081). Images built with the "devlicense" tag
// trust one more root, whose private key is derived from a public label:
// anyone can sign with it, so it exists only to try the premium modules on a
// development image. Release images are built without the tag and refuse
// every document under this kid.

// DevRootKid names the development root and its registry.
const DevRootKid = "dev-root"

// ErrNoDevRoot is returned by DevDocuments in a build without the
// development root.
var ErrNoDevRoot = errors.New("this build does not trust the development root (build with -tags devlicense)")
