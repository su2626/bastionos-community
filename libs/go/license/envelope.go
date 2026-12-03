// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Format identifiers and domain-separation prefixes. A signature made for
// one document type is never valid for another.
const (
	LicenseFormat   = "bastionos-license"
	RegistryFormat  = "bastionos-trust-registry"
	FormatVersion   = 1
	licenseDomain   = "bastionos-license/v1\n"
	registryDomain  = "bastionos-trust-registry/v1\n"
	maxDocumentSize = 64 << 10
)

// Envelope is the serialized form of a signed document.
type Envelope struct {
	Format  string `json:"format"`
	V       int    `json:"v"`
	Kid     string `json:"kid,omitempty"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

var b64 = base64.RawURLEncoding

func signedMessage(domain string, payload []byte) []byte {
	msg := make([]byte, 0, len(domain)+len(payload))
	msg = append(msg, domain...)
	return append(msg, payload...)
}

// Verification errors.
var (
	// ErrMalformed is returned for documents that cannot be parsed.
	ErrMalformed = errors.New("malformed document")
	// ErrBadSignature is returned when a signature does not verify.
	ErrBadSignature = errors.New("signature verification failed")
)

// openEnvelope parses an envelope and returns it with its raw payload and
// signature. It does not verify the signature.
func openEnvelope(doc []byte, format string) (Envelope, []byte, []byte, error) {
	var env Envelope
	if len(doc) > maxDocumentSize {
		return env, nil, nil, fmt.Errorf("%w: too large", ErrMalformed)
	}
	if err := strictUnmarshal(doc, &env); err != nil {
		return env, nil, nil, fmt.Errorf("%w: envelope", ErrMalformed)
	}
	if env.Format != format || env.V != FormatVersion {
		return env, nil, nil, fmt.Errorf("%w: unsupported format or version", ErrMalformed)
	}
	payload, err := b64.DecodeString(env.Payload)
	if err != nil {
		return env, nil, nil, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	sig, err := b64.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return env, nil, nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	return env, payload, sig, nil
}

// strictUnmarshal rejects unknown fields and trailing data.
func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}
