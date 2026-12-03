// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package webauthntest provides a software authenticator for tests: it
// answers WebAuthn ceremonies the way a browser and a security key would,
// with an ES256 key pair and "none" attestation (ADR-0056).
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

var b64 = base64.RawURLEncoding

const idLen = 32

// Key is a software authenticator. Its fields may be changed to make it
// misbehave: another Origin (a phishing page), a Counter that goes back (a
// clone), another Priv (a forged signature).
type Key struct {
	Priv    *ecdsa.PrivateKey
	ID      []byte
	Counter uint32
	Origin  string
	RPID    string
}

// New returns a key for the relying party rpID, used from origin.
func New(t testing.TB, origin, rpID string) *Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, idLen)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &Key{Priv: priv, ID: id, Origin: origin, RPID: rpID}
}

// Challenge returns the challenge of options ({"publicKey": …}).
func Challenge(t testing.TB, options []byte) string {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options %s: %v", options, err)
	}
	return o.PublicKey.Challenge
}

func (k *Key) clientData(t testing.TB, typ, challenge string) []byte {
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.Origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (k *Key) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(k.RPID))
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.Counter)
	return append(out, attested...)
}

// Create answers navigator.credentials.create with options, as JSON.
func (k *Key) Create(t testing.TB, options []byte) []byte {
	t.Helper()
	pub, err := k.Priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID: none
	if len(k.ID) != idLen {
		t.Fatalf("credential ID of %d bytes", len(k.ID))
	}
	attested = binary.BigEndian.AppendUint16(attested, idLen)
	attested = append(attested, k.ID...)
	attested = append(attested, cose...)
	obj, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{},
		"authData": k.authData(0x45, attested)}) // UP, UV, AT
	if err != nil {
		t.Fatal(err)
	}
	cd := k.clientData(t, "webauthn.create", Challenge(t, options))
	b, err := json.Marshal(map[string]any{"id": b64.EncodeToString(k.ID), "rawId": b64.EncodeToString(k.ID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(obj)}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Get answers navigator.credentials.get with options for the user handle
// user, as JSON, counting one more signature.
func (k *Key) Get(t testing.TB, options []byte, user []byte) []byte {
	t.Helper()
	k.Counter++
	ad := k.authData(0x05, nil) // UP, UV
	cd := k.clientData(t, "webauthn.get", Challenge(t, options))
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"id": b64.EncodeToString(k.ID), "rawId": b64.EncodeToString(k.ID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(user)}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
