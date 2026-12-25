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

// Connection says whether an installation must reach the Control Center
// (ADR-0162). It is chosen before the license is issued and signed with
// it, so that the installation cannot change it.
type Connection string

const (
	// ConnectionUnset is a license issued before the field existed: the
	// installation is never closed for want of contact, and learns of a
	// revocation from a trust registry only.
	ConnectionUnset Connection = ""
	// ConnectionConnected means the installation contacts the Control Center
	// every day; a revocation applies at once, and after ContactGrace
	// without a contact the Enterprise functions close.
	ConnectionConnected Connection = "connected"
	// ConnectionIsolated means the installation never contacts the Control
	// Center, and nothing closes for it.
	ConnectionIsolated Connection = "isolated"
)

// ContactGrace is how long a connected installation keeps its Enterprise
// functions without a contact (product owner, 2026-12-23).
const ContactGrace = 14 * 24 * time.Hour

// MaxExtension bounds how far a grace extension may reach after it is
// signed.
const MaxExtension = 90 * 24 * time.Hour

// Formats of the documents an operational key signs besides licenses.
const (
	AnswerFormat    = "bastionos-license-status"
	ExtensionFormat = "bastionos-grace-extension"
	answerDomain    = "bastionos-license-status/v1\n"
	extensionDomain = "bastionos-grace-extension/v1\n"
)

// Statuses of a license in the Control Center's answer. AnswerRevoked closes
// the license at once and AnswerSuperseded after ReplacementGrace; the
// license itself carries the rest.
const (
	AnswerValid       = "valid"
	AnswerSuperseded  = "superseded"
	AnswerRevoked     = "revoked"
	AnswerExpired     = "expired"
	AnswerNotYetValid = "not_yet_valid"
)

var answerStatuses = []string{AnswerValid, AnswerSuperseded, AnswerRevoked, AnswerExpired, AnswerNotYetValid}

// AnswerValidity is how long a signed status may be delivered; a longer one
// is refused.
const AnswerValidity = 72 * time.Hour

// ReplacementGrace is how long a connected license keeps working once the
// license that replaces it is in force: the time to import the new one.
const ReplacementGrace = 14 * 24 * time.Hour

// Answer is the status of a license that the Control Center signs ahead and
// delivers when the installation contacts it. The part that signs needs not
// be the one installations reach: a contact is as old as IssuedAt, so that
// a status kept and presented again gains nothing.
type Answer struct {
	LicenseID      string `json:"license_id"`
	InstallationID string `json:"installation_id"`
	Status         string `json:"status"`
	// IssuedAt never goes back for a license: an installation refuses a
	// status older than the last it accepted.
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// SupersededAt is the start of the license that replaces this one; with
	// AnswerSuperseded only, and always.
	SupersededAt *time.Time `json:"superseded_at,omitempty"`
}

// Extension is a signed file that keeps the Enterprise functions of a
// connected installation open until Until without a contact, such as during
// an outage of the Control Center. It never lifts a revocation nor the end
// of the license.
type Extension struct {
	LicenseID      string    `json:"license_id"`
	InstallationID string    `json:"installation_id"`
	IssuedAt       time.Time `json:"issued_at"`
	Until          time.Time `json:"until"`
}

// Validate checks an answer; both sides run it.
func (a *Answer) Validate() error {
	if !idPattern.MatchString(a.LicenseID) || !idPattern.MatchString(a.InstallationID) ||
		!slices.Contains(answerStatuses, a.Status) || a.IssuedAt.IsZero() ||
		!a.ExpiresAt.After(a.IssuedAt) || a.ExpiresAt.Sub(a.IssuedAt) > AnswerValidity ||
		(a.Status == AnswerSuperseded) != (a.SupersededAt != nil) || (a.SupersededAt != nil && a.SupersededAt.IsZero()) {
		return errors.New("invalid license status")
	}
	return nil
}

// Validate checks an extension; both sides run it.
func (e *Extension) Validate() error {
	if !idPattern.MatchString(e.LicenseID) || !idPattern.MatchString(e.InstallationID) || e.IssuedAt.IsZero() ||
		!e.Until.After(e.IssuedAt) || e.Until.Sub(e.IssuedAt) > MaxExtension {
		return errors.New("invalid grace extension")
	}
	return nil
}

// verifyOperational opens a document signed by an operational key of reg
// into v and returns the key.
func verifyOperational(doc []byte, format, domain string, reg *TrustRegistry, v any) (TrustedKey, error) {
	if reg == nil {
		return TrustedKey{}, errors.New("nil trust registry")
	}
	env, payload, sig, err := openEnvelope(doc, format)
	if err != nil {
		return TrustedKey{}, err
	}
	pub, tk, ok := reg.key(env.Kid)
	if !ok {
		return TrustedKey{}, ErrUnknownKey
	}
	if !ed25519.Verify(pub, signedMessage(domain, payload), sig) {
		return TrustedKey{}, ErrBadSignature
	}
	if err := strictUnmarshal(payload, v); err != nil {
		return TrustedKey{}, fmt.Errorf("%w: %s payload", ErrMalformed, format)
	}
	return tk, nil
}

// VerifyAnswer checks the signature of an answer against a verified trust
// registry. The caller compares the license and the installation with its
// own, and the dates with its clock and the last status accepted.
func VerifyAnswer(doc []byte, reg *TrustRegistry) (*Answer, error) {
	var a Answer
	tk, err := verifyOperational(doc, AnswerFormat, answerDomain, reg, &a)
	if err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if a.IssuedAt.Before(tk.NotBefore) || a.IssuedAt.After(tk.NotAfter) {
		return nil, ErrKeyWindow
	}
	return &a, nil
}

// VerifyExtension checks the signature of a grace extension against a
// verified trust registry. The caller compares the license and the
// installation with its own.
func VerifyExtension(doc []byte, reg *TrustRegistry) (*Extension, error) {
	var e Extension
	tk, err := verifyOperational(doc, ExtensionFormat, extensionDomain, reg, &e)
	if err != nil {
		return nil, err
	}
	if err := e.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if e.IssuedAt.Before(tk.NotBefore) || e.IssuedAt.After(tk.NotAfter) {
		return nil, ErrKeyWindow
	}
	return &e, nil
}

// IsExtension reports whether doc is a grace extension by its format,
// unverified: a license import takes one in the same field.
func IsExtension(doc []byte) bool {
	_, _, _, err := openEnvelope(doc, ExtensionFormat)
	return err == nil
}
