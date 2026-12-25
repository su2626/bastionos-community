// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Inspection is what a valid license grants, as an operator reads it.
type Inspection struct {
	RegistryVersion uint64  `json:"registry_version"`
	Kid             string  `json:"kid"`
	Status          Status  `json:"status"`
	LicenseID       string  `json:"license_id"`
	CustomerID      string  `json:"customer_id"`
	Edition         Edition `json:"edition"`
	// Tier is the edition among the four (ADR-0098); a legacy edition is
	// mapped.
	Tier Edition `json:"tier"`
	// MaxAssets caps the assets of the bastion, 0 unlimited (AssetCap:
	// a legacy edition shows the cap of the edition it reads as).
	MaxAssets int `json:"max_assets"`
	// Features are the Enterprise features the edition opens.
	Features             []Feature `json:"features"`
	Modules              []string  `json:"modules"`
	TotalPrivilegedUsers int       `json:"total_privileged_users"`
	NotBefore            time.Time `json:"not_before"`
	NotAfter             time.Time `json:"not_after"`
	GraceUntil           time.Time `json:"grace_until"`
	InstanceBinding      string    `json:"instance_binding,omitempty"`
	// Connection is connected or isolated, absent from an older license
	// (ADR-0162).
	Connection Connection `json:"connection,omitempty"`
}

// Inspect verifies a trust registry, then a license against it, at time
// now. A nil root means the roots compiled into this release.
func Inspect(registryDoc, licenseDoc []byte, root ed25519.PublicKey, minVersion uint64, now time.Time) (*Inspection, error) {
	var reg *TrustRegistry
	var err error
	if root == nil {
		reg, err = VerifyTrustedRegistry(registryDoc, minVersion)
	} else {
		reg, err = VerifyRegistry(registryDoc, root, minVersion)
	}
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	v, err := VerifyLicense(licenseDoc, reg, now)
	if err != nil {
		return nil, fmt.Errorf("license: %w", err)
	}
	p := v.Payload
	out := &Inspection{
		RegistryVersion:      reg.Version,
		Kid:                  v.Kid,
		Status:               v.Status,
		LicenseID:            p.LicenseID,
		CustomerID:           p.CustomerID,
		Edition:              p.Edition,
		Tier:                 p.Edition.Tier(),
		MaxAssets:            p.AssetCap(),
		Features:             Features(p.Edition),
		Modules:              p.Modules,
		TotalPrivilegedUsers: p.TotalPrivilegedUsers,
		NotBefore:            p.NotBefore,
		NotAfter:             p.NotAfter,
		GraceUntil:           p.NotAfter.Add(time.Duration(p.GraceDays) * 24 * time.Hour),
		InstanceBinding:      p.InstanceBinding,
		Connection:           p.Connection,
	}
	if out.Modules == nil {
		out.Modules = []string{}
	}
	return out, nil
}

// ErrFileTooLarge is returned by ReadDocument for a file over 64 KiB.
var ErrFileTooLarge = errors.New("file larger than 64 KiB")

// ReadDocument reads a license or registry file. It reads at most one byte
// more than a document may hold, so an oversized file is never loaded.
func ReadDocument(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a path given by the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDocumentSize {
		return nil, ErrFileTooLarge
	}
	return b, nil
}

// ParsePublicKey decodes a base64url Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	pub, err := b64.DecodeString(s)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64url Ed25519 public key")
	}
	return ed25519.PublicKey(pub), nil
}
