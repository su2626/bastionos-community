// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import "time"

// Connections before sign-in are limited per source by preauth.Limiter
// (external test of 2026-12-10, B2). kexTimeout is how long a connection
// has to finish its key exchange and ask to sign in; the sign-in itself
// then has signInTimeout.
const (
	kexTimeout    = 30 * time.Second
	signInTimeout = 3 * time.Minute
)
