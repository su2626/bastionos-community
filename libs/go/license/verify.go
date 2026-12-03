// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Status is the time-dependent state of a cryptographically valid license.
type Status string

// License statuses. None of them may ever disable core PAM features: they
// only drive premium module entitlements (ADR-0013).
const (
	StatusNotYetValid Status = "not_yet_valid"
	StatusActive      Status = "active"
	StatusGrace       Status = "grace"
	StatusExpired     Status = "expired"
)

// Verification errors.
var (
	ErrUnknownKey = errors.New("unknown or revoked signing key")
	ErrKeyWindow  = errors.New("license issued outside the signing key validity window")
	ErrRevoked    = errors.New("license revoked")
)

// Verified is the result of a successful verification.
type Verified struct {
	Payload Payload
	Kid     string
	Status  Status
}

// VerifyLicense checks a license document against a verified trust registry
// at time now. It never contacts a server.
func VerifyLicense(doc []byte, reg *TrustRegistry, now time.Time) (*Verified, error) {
	if reg == nil {
		return nil, errors.New("nil trust registry")
	}
	env, payload, sig, err := openEnvelope(doc, LicenseFormat)
	if err != nil {
		return nil, err
	}
	pub, tk, ok := reg.key(env.Kid)
	if !ok {
		return nil, ErrUnknownKey
	}
	if !ed25519.Verify(pub, signedMessage(licenseDomain, payload), sig) {
		return nil, ErrBadSignature
	}
	var p Payload
	if err := strictUnmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("%w: license payload", ErrMalformed)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.IssuedAt.Before(tk.NotBefore) || p.IssuedAt.After(tk.NotAfter) {
		return nil, ErrKeyWindow
	}
	if slices.Contains(reg.RevokedLicenseIDs, p.LicenseID) {
		return nil, ErrRevoked
	}
	return &Verified{Payload: p, Kid: env.Kid, Status: statusAt(p, now)}, nil
}

func statusAt(p Payload, now time.Time) Status {
	switch {
	case now.Before(p.NotBefore):
		return StatusNotYetValid
	case !now.After(p.NotAfter):
		return StatusActive
	case !now.After(p.NotAfter.Add(time.Duration(p.GraceDays) * 24 * time.Hour)):
		return StatusGrace
	default:
		return StatusExpired
	}
}
