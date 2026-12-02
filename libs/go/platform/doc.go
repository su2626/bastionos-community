// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 Lefeuvre IT Systems

// Package platform holds the shared runtime building blocks used by every
// BastionOS Go service: configuration loading, structured logging, health
// and readiness probes, build information and an HTTP server with graceful
// drain. It deliberately depends on the Go standard library only.
package platform
