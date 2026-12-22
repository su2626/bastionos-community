// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
)

// MaxBundleSize bounds a bundle file: two documents, JSON-escaped.
const MaxBundleSize = 3 * maxDocumentSize

// SplitBundle reads the file a license is delivered in (control center
// ADR-0011, and "controlplane license dev"): {"license": "...",
// "registry": "..."}, the registry optional. It returns the two documents
// as they are, unverified: they are checked as if imported apart. ok is
// false for anything else, a bare license envelope included.
func SplitBundle(doc []byte) (licenseDoc, registryDoc []byte, ok bool) {
	if len(doc) > MaxBundleSize {
		return nil, nil, false
	}
	var b struct {
		License  *string `json:"license"`
		Registry *string `json:"registry"`
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || b.License == nil || *b.License == "" {
		return nil, nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, false
	}
	if b.Registry != nil {
		if *b.Registry == "" {
			return nil, nil, false
		}
		registryDoc = []byte(*b.Registry)
	}
	return []byte(*b.License), registryDoc, true
}

// ReadLicenseFile reads a license file given by the operator: a bare
// license or a bundle, up to MaxBundleSize.
func ReadLicenseFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a path given by the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxBundleSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBundleSize {
		return nil, ErrFileTooLarge
	}
	return b, nil
}
