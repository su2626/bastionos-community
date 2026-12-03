// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package license verifies BastionOS licenses offline (ADR-0013, EP-LIC-01).
//
// The format is owned by the control center (bastionos-control-center,
// docs/LICENSE-FORMAT.md), which signs; this package only verifies. Both
// sides pass the same test vectors (testdata/vectors.json, copied from the
// control center).
//
// Rules:
//   - A signature covers the exact payload bytes after a domain-separation
//     string; JSON is never re-serialized, so there is no canonicalization.
//   - Only Ed25519 from the Go standard library is used.
//   - Decoding is strict: unknown fields, trailing data and documents over
//     64 KiB are rejected. There is no asset-limit field.
//   - A license only drives premium entitlements. No status and no error of
//     this package may disable a core feature (access, sessions, MFA, audit,
//     log export, break-glass).
package license
