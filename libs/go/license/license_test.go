// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKey derives a deterministic key from a public label. These keys are
// TEST ONLY: their seeds are derivable from this source file.
func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("bastionos test vector key, never use in production: " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

var (
	ctx       = context.Background()
	rootKey   = testKey("root")
	opKey     = testKey("op-2026-11")
	otherKey  = testKey("attacker")
	issuedAt  = time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	notBefore = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2027, 11, 17, 0, 0, 0, 0, time.UTC)
)

func signer() testSigner {
	return testSigner{Keys: map[string]ed25519.PrivateKey{
		"root-2026":  rootKey,
		"op-2026-11": opKey,
		"rogue":      otherKey,
	}}
}

// testSigner signs with in-memory keys. The core never signs licenses: this
// stands in for the control center so that the tests can forge documents.
type testSigner struct {
	Keys map[string]ed25519.PrivateKey
}

func seal(_ context.Context, format, domain, kid string, payload []byte, s testSigner) ([]byte, error) {
	k, ok := s.Keys[kid]
	if !ok {
		return nil, fmt.Errorf("unknown signing key %q", kid)
	}
	sig := ed25519.Sign(k, signedMessage(domain, payload))
	return json.Marshal(Envelope{Format: format, V: FormatVersion, Kid: kid, Payload: b64.EncodeToString(payload), Sig: b64.EncodeToString(sig)})
}

func signLicense(ctx context.Context, p Payload, kid string, s testSigner) ([]byte, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return seal(ctx, LicenseFormat, licenseDomain, kid, payload, s)
}

func signRegistry(ctx context.Context, r TrustRegistry, kid string, s testSigner) ([]byte, error) {
	payload, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return seal(ctx, RegistryFormat, registryDomain, kid, payload, s)
}

func registry(version uint64) TrustRegistry {
	return TrustRegistry{
		Version:  version,
		IssuedAt: issuedAt,
		Keys: []TrustedKey{{
			Kid:       "op-2026-11",
			PublicKey: b64.EncodeToString(opKey.Public().(ed25519.PublicKey)),
			NotBefore: notBefore,
			NotAfter:  notBefore.AddDate(0, 6, 0),
		}},
		RevokedKids:       []string{},
		RevokedLicenseIDs: []string{"lic-revoked"},
	}
}

func proPayload() Payload {
	return Payload{
		LicenseID:               "lic-0001",
		CustomerID:              "cus-acme",
		Edition:                 EditionPro,
		Modules:                 []string{"access-workflow", "secrets-autopilot"},
		IncludedPrivilegedUsers: 10,
		SeatPacks:               []SeatPack{{SKU: "pro-seats-5", Quantity: 2, Seats: 5}},
		TotalPrivilegedUsers:    20,
		BillingCadence:          CadenceAnnual,
		NotBefore:               notBefore,
		NotAfter:                notAfter,
		GraceDays:               7,
		IssuedAt:                issuedAt,
	}
}

func mustRegistry(t *testing.T) *TrustRegistry {
	t.Helper()
	doc, err := signRegistry(ctx, registry(3), "root-2026", signer())
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyRegistry(doc, rootKey.Public().(ed25519.PublicKey), 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRoundTripAndStatuses(t *testing.T) {
	reg := mustRegistry(t)
	doc, err := signLicense(ctx, proPayload(), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now  time.Time
		want Status
	}{
		{notBefore.Add(-time.Hour), StatusNotYetValid},
		{notBefore.Add(time.Hour), StatusActive},
		{notAfter, StatusActive},
		{notAfter.Add(6 * 24 * time.Hour), StatusGrace},
		{notAfter.Add(8 * 24 * time.Hour), StatusExpired},
	} {
		v, err := VerifyLicense(doc, reg, tc.now)
		if err != nil {
			t.Fatalf("verify at %s: %v", tc.now, err)
		}
		if v.Status != tc.want {
			t.Errorf("at %s: status %s, want %s", tc.now, v.Status, tc.want)
		}
	}
}

func TestTamperingIsDetected(t *testing.T) {
	reg := mustRegistry(t)
	doc, _ := signLicense(ctx, proPayload(), "op-2026-11", signer())
	var env Envelope
	_ = json.Unmarshal(doc, &env)

	// Raise the seat count without re-signing.
	raw, _ := b64.DecodeString(env.Payload)
	forged := bytes.Replace(raw, []byte(`"total_privileged_users":20`), []byte(`"total_privileged_users":99`), 1)
	env2 := env
	env2.Payload = b64.EncodeToString(forged)
	tampered, _ := json.Marshal(env2)
	if _, err := VerifyLicense(tampered, reg, issuedAt); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered payload: %v", err)
	}

	// Signed by a key absent from the registry.
	rogue, _ := signLicense(ctx, proPayload(), "rogue", signer())
	if _, err := VerifyLicense(rogue, reg, issuedAt); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("rogue kid: %v", err)
	}

	// Rogue key relabelled with the trusted kid.
	var renv Envelope
	_ = json.Unmarshal(rogue, &renv)
	renv.Kid = "op-2026-11"
	relabelled, _ := json.Marshal(renv)
	if _, err := VerifyLicense(relabelled, reg, issuedAt); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("relabelled kid: %v", err)
	}
}

func TestCrossDocumentReplayRejected(t *testing.T) {
	// A registry signature made by the operational key must not verify as a
	// license, thanks to domain separation, even with an identical payload.
	reg := mustRegistry(t)
	regDoc, _ := signRegistry(ctx, registry(3), "op-2026-11", signer())
	var env Envelope
	_ = json.Unmarshal(regDoc, &env)
	env.Format = LicenseFormat
	asLicense, _ := json.Marshal(env)
	if _, err := VerifyLicense(asLicense, reg, issuedAt); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("cross-type replay: %v", err)
	}
}

func TestRevocationAndKeyWindow(t *testing.T) {
	reg := mustRegistry(t)
	p := proPayload()
	p.LicenseID = "lic-revoked"
	doc, _ := signLicense(ctx, p, "op-2026-11", signer())
	if _, err := VerifyLicense(doc, reg, issuedAt); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked license: %v", err)
	}

	p = proPayload()
	p.IssuedAt = notBefore.AddDate(1, 0, 0) // after the key's window
	doc, _ = signLicense(ctx, p, "op-2026-11", signer())
	if _, err := VerifyLicense(doc, reg, issuedAt); !errors.Is(err, ErrKeyWindow) {
		t.Fatalf("outside key window: %v", err)
	}

	r := registry(4)
	r.RevokedKids = []string{"op-2026-11"}
	rdoc, _ := signRegistry(ctx, r, "root-2026", signer())
	reg2, err := VerifyRegistry(rdoc, rootKey.Public().(ed25519.PublicKey), 3)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ = signLicense(ctx, proPayload(), "op-2026-11", signer())
	if _, err := VerifyLicense(doc, reg2, issuedAt); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("revoked kid: %v", err)
	}
}

func TestRegistryRollbackAndRootSignature(t *testing.T) {
	root := rootKey.Public().(ed25519.PublicKey)
	old, _ := signRegistry(ctx, registry(2), "root-2026", signer())
	if _, err := VerifyRegistry(old, root, 3); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	notRoot, _ := signRegistry(ctx, registry(5), "op-2026-11", signer())
	if _, err := VerifyRegistry(notRoot, root, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("registry signed by non-root key: %v", err)
	}
}

func TestStrictDecoding(t *testing.T) {
	reg := mustRegistry(t)
	// A field that is not part of the format must be rejected, even when
	// correctly signed.
	raw, _ := json.Marshal(proPayload())
	withAssets := bytes.Replace(raw, []byte(`{`), []byte(`{"max_nodes":100,`), 1)
	doc, err := seal(ctx, LicenseFormat, licenseDomain, "op-2026-11", withAssets, signer())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLicense(doc, reg, issuedAt); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown field accepted: %v", err)
	}
	good, _ := signLicense(ctx, proPayload(), "op-2026-11", signer())
	for name, bad := range map[string][]byte{
		"trailing":   append(append([]byte{}, good...), []byte(` {}`)...),
		"not json":   []byte("hello"),
		"wrong fmt":  bytes.Replace(good, []byte(LicenseFormat), []byte("other-format"), 1),
		"wrong ver":  bytes.Replace(good, []byte(`"v":1`), []byte(`"v":2`), 1),
		"too large":  bytes.Repeat([]byte(" "), maxDocumentSize+1),
		"short sig":  bytes.Replace(good, []byte(`"sig":"`), []byte(`"sig":"AA`), 1),
		"extra envf": bytes.Replace(good, []byte(`{`), []byte(`{"alg":"none",`), 1),
	} {
		if _, err := VerifyLicense(bad, reg, issuedAt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPayloadValidation(t *testing.T) {
	for name, mut := range map[string]func(*Payload){
		"total mismatch":       func(p *Payload) { p.TotalPrivilegedUsers = 21 },
		"pack size not sold":   func(p *Payload) { p.SeatPacks[0].Seats = 7; p.TotalPrivilegedUsers = 24 },
		"unknown module":       func(p *Payload) { p.Modules = append(p.Modules, "mining") },
		"duplicate module":     func(p *Payload) { p.Modules = []string{"access-workflow", "access-workflow"} },
		"bad edition":          func(p *Payload) { p.Edition = "gold" },
		"community with seats": func(p *Payload) { p.Edition = EditionCommunity },
		"dates reversed":       func(p *Payload) { p.NotAfter = p.NotBefore },
		"grace too long":       func(p *Payload) { p.GraceDays = 365 },
		"bad id":               func(p *Payload) { p.LicenseID = "../etc" },
		"bad cadence":          func(p *Payload) { p.BillingCadence = "weekly" },
	} {
		p := proPayload()
		p.SeatPacks = append([]SeatPack{}, p.SeatPacks...)
		mut(&p)
		if err := p.Validate(); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := proPayload()
	c.Edition, c.Modules, c.SeatPacks, c.IncludedPrivilegedUsers, c.TotalPrivilegedUsers, c.BillingCadence =
		EditionCommunity, nil, nil, 0, 0, CadenceNone
	if err := c.Validate(); err != nil {
		t.Fatalf("community: %v", err)
	}
	e := proPayload()
	e.Edition, e.SeatPacks, e.TotalPrivilegedUsers = EditionEnterprise, []SeatPack{{SKU: "ent-custom", Quantity: 1, Seats: 137}}, 147
	if err := e.Validate(); err != nil {
		t.Fatalf("enterprise custom pack: %v", err)
	}
}

// Vectors of the control center (pkg/license/testdata/vectors.json there),
// copied unchanged: the core must accept and refuse exactly what they say.
type vectors struct {
	Comment        string          `json:"comment"`
	RootPublicKey  string          `json:"root_public_key"`
	MinRegistryVer uint64          `json:"min_registry_version"`
	Registry       json.RawMessage `json:"registry"`
	Cases          []vectorCase    `json:"cases"`
	// The other documents an operational key signs (contact.go).
	Answer    json.RawMessage `json:"answer"`
	Extension json.RawMessage `json:"extension"`
}

type vectorCase struct {
	Name       string          `json:"name"`
	License    json.RawMessage `json:"license"`
	At         time.Time       `json:"at"`
	WantStatus Status          `json:"want_status,omitempty"`
	WantError  string          `json:"want_error,omitempty"`
}

func buildVectors(t *testing.T) []byte {
	t.Helper()
	regDoc, err := signRegistry(ctx, registry(3), "root-2026", signer())
	if err != nil {
		t.Fatal(err)
	}
	pro, _ := signLicense(ctx, proPayload(), "op-2026-11", signer())
	rogue, _ := signLicense(ctx, proPayload(), "rogue", signer())
	rev := proPayload()
	rev.LicenseID = "lic-revoked"
	revoked, _ := signLicense(ctx, rev, "op-2026-11", signer())
	conn := connectedPayload()
	connected, _ := signLicense(ctx, conn, "op-2026-11", signer())
	iso := connectedPayload()
	iso.LicenseID, iso.Connection = "lic-isolated", ConnectionIsolated
	isolated, _ := signLicense(ctx, iso, "op-2026-11", signer())
	answer, err := signAnswer(ctx, testAnswer(), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	extension, err := signExtension(ctx, testExtension(), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	v := vectors{
		Comment:        "TEST ONLY keys derived from public labels in license_test.go. Never trust these keys in production.",
		RootPublicKey:  b64.EncodeToString(rootKey.Public().(ed25519.PublicKey)),
		MinRegistryVer: 1,
		Registry:       regDoc,
		Cases: []vectorCase{
			{Name: "pro-active", License: pro, At: notBefore.AddDate(0, 1, 0), WantStatus: StatusActive},
			{Name: "pro-grace", License: pro, At: notAfter.Add(3 * 24 * time.Hour), WantStatus: StatusGrace},
			{Name: "pro-expired", License: pro, At: notAfter.Add(30 * 24 * time.Hour), WantStatus: StatusExpired},
			{Name: "unknown-kid", License: rogue, At: issuedAt, WantError: "unknown_key"},
			{Name: "revoked", License: revoked, At: issuedAt, WantError: "revoked"},
			{Name: "connected", License: connected, At: issuedAt, WantStatus: StatusActive},
			{Name: "isolated", License: isolated, At: issuedAt, WantStatus: StatusActive},
		},
		Answer:    answer,
		Extension: extension,
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The same inputs give the same bytes (Ed25519 is deterministic): the
	// payload types of both sides serialize alike.
	if got := buildVectors(t); !bytes.Equal(got, want) {
		t.Fatal("vectors differ from the control center's: copy them again, or align the payload types")
	}
	// Verify the committed vectors exactly as a consumer would.
	var v vectors
	if err := json.Unmarshal(want, &v); err != nil {
		t.Fatal(err)
	}
	root, _ := b64.DecodeString(v.RootPublicKey)
	reg, err := VerifyRegistry(v.Registry, root, v.MinRegistryVer)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]error{"unknown_key": ErrUnknownKey, "revoked": ErrRevoked}
	for _, c := range v.Cases {
		res, err := VerifyLicense(c.License, reg, c.At)
		if c.WantError != "" {
			if !errors.Is(err, codes[c.WantError]) {
				t.Errorf("%s: err=%v want %s", c.Name, err, c.WantError)
			}
			continue
		}
		if err != nil || res.Status != c.WantStatus {
			t.Errorf("%s: status=%v err=%v want %s", c.Name, res, err, c.WantStatus)
		}
	}
	if strings.Contains(string(want), "PRIVATE") {
		t.Fatal("vectors must not contain private material")
	}
}
