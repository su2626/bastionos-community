// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func connectedPayload() Payload {
	return Payload{LicenseID: "lic-connected", CustomerID: "cus-acme", Edition: EditionStandard, MaxAssets: 500, Modules: []string{},
		SeatPacks: []SeatPack{}, BillingCadence: CadenceAnnual, NotBefore: notBefore, NotAfter: notAfter, GraceDays: 14,
		InstanceBinding: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", IssuedAt: issuedAt, Connection: ConnectionConnected}
}

func testAnswer() Answer {
	return Answer{LicenseID: "lic-connected", InstallationID: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", Status: AnswerValid,
		IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(AnswerValidity)}
}

func testExtension() Extension {
	return Extension{LicenseID: "lic-connected", InstallationID: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", IssuedAt: issuedAt,
		Until: issuedAt.AddDate(0, 0, 30)}
}

func signAnswer(ctx context.Context, a Answer, kid string, s testSigner) ([]byte, error) {
	payload, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return seal(ctx, AnswerFormat, answerDomain, kid, payload, s)
}

func signExtension(ctx context.Context, e Extension, kid string, s testSigner) ([]byte, error) {
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return seal(ctx, ExtensionFormat, extensionDomain, kid, payload, s)
}

// The mode is signed in Basic, Standard and Ultimate licenses only, and
// optional: licenses issued before it verify as they did.
func TestConnectionField(t *testing.T) {
	for _, c := range []Connection{ConnectionUnset, ConnectionConnected, ConnectionIsolated} {
		p := connectedPayload()
		p.Connection = c
		if err := p.Validate(); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
	p := connectedPayload()
	p.Connection = "sometimes"
	if !errors.Is(p.Validate(), ErrInvalidPayload) {
		t.Error("unknown mode accepted")
	}
	p = proPayload()
	p.Connection = ConnectionConnected
	if !errors.Is(p.Validate(), ErrInvalidPayload) {
		t.Error("mode on a legacy edition accepted")
	}
}

// Answers and extensions verify with a published key only, inside its
// window, and one never passes for the other nor for a license.
func TestAnswerAndExtension(t *testing.T) {
	reg := mustRegistry(t)
	a, err := signAnswer(ctx, testAnswer(), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyAnswer(a, reg); err != nil || *got != testAnswer() {
		t.Fatalf("answer: %+v %v", got, err)
	}
	e, err := signExtension(ctx, testExtension(), "op-2026-11", signer())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := VerifyExtension(e, reg); err != nil || *got != testExtension() {
		t.Fatalf("extension: %+v %v", got, err)
	}
	if _, err := VerifyExtension(a, reg); !errors.Is(err, ErrMalformed) {
		t.Errorf("answer as an extension: %v", err)
	}
	if _, err := VerifyLicense(e, reg, issuedAt); !errors.Is(err, ErrMalformed) {
		t.Errorf("extension as a license: %v", err)
	}
	rogue, _ := signAnswer(ctx, testAnswer(), "rogue", signer())
	if _, err := VerifyAnswer(rogue, reg); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("rogue key: %v", err)
	}
	late := testAnswer()
	late.IssuedAt = notBefore.AddDate(1, 0, 0)
	late.ExpiresAt = late.IssuedAt.Add(AnswerValidity)
	doc, _ := signAnswer(ctx, late, "op-2026-11", signer())
	if _, err := VerifyAnswer(doc, reg); !errors.Is(err, ErrKeyWindow) {
		t.Errorf("outside the key's window: %v", err)
	}
	long := testExtension()
	long.Until = long.IssuedAt.Add(MaxExtension + time.Hour)
	if long.Validate() == nil {
		t.Error("extension past the bound accepted")
	}
	bad := testAnswer()
	bad.ExpiresAt = bad.IssuedAt.Add(AnswerValidity + time.Second)
	if bad.Validate() == nil {
		t.Error("status valid for too long accepted")
	}
}

// The start of the replacement goes with the status superseded, and only it.
func TestAnswerSupersededAt(t *testing.T) {
	at := issuedAt
	for status, want := range map[string]bool{AnswerSuperseded: true, AnswerValid: false, AnswerRevoked: false} {
		a := testAnswer()
		a.Status = status
		if (a.Validate() == nil) == want {
			t.Errorf("%s without the date", status)
		}
		a.SupersededAt = &at
		if (a.Validate() == nil) != want {
			t.Errorf("%s with the date", status)
		}
	}
}
