// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/su2626/bastionos/libs/go/license"
)

func bundleOf(t *testing.T, lic, reg []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"license": string(lic), "registry": string(reg)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestImportBundle: the file from the customer portal (control center
// ADR-0011) is imported in one go on an installation with no registry,
// and its registry is checked as one imported apart.
func TestImportBundle(t *testing.T) {
	s, db, _ := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-bundle")

	// A registry signed by another key than the root is refused, bundled
	// or not: the bundle trusts nothing more.
	forged := seal(t, license.RegistryFormat, "bastionos-trust-registry/v1\n", "root", testKey("forger"), license.TrustRegistry{
		Version: 9, IssuedAt: t0,
		Keys: []license.TrustedKey{{
			Kid: "op", PublicKey: b64.EncodeToString(testKey("forger").Public().(ed25519.PublicKey)),
			NotBefore: keyStart, NotAfter: keyStart.AddDate(2, 0, 0),
		}},
		RevokedKids: []string{}, RevokedLicenseIDs: []string{},
	})
	forgedLicense := seal(t, license.LicenseFormat, "bastionos-license/v1\n", "op", testKey("forger"), payload("lic-forged", 10))
	_, err := s.Import(ctx, admin, bundleOf(t, forgedLicense, forged), nil)
	refused(t, err, ReasonInvalidRegistry)

	// A bare license on a new installation: no registry.
	_, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-1", 10)), nil)
	refused(t, err, ReasonNoRegistry)

	st, err := s.Import(ctx, admin, bundleOf(t, licenseDoc(t, payload("lic-1", 10)), registryDoc(t, 3)), nil)
	if err != nil || st.License == nil || st.License.LicenseID != "lic-1" || st.RegistryVersion != 3 {
		t.Fatalf("bundle: %+v %v", st, err)
	}
	// Stored as two documents: a bare license next uses the stored registry.
	if st, err = s.Import(ctx, admin, licenseDoc(t, payload("lic-2", 10)), nil); err != nil || st.License.LicenseID != "lic-2" {
		t.Fatalf("bare license after a bundle: %+v %v", st, err)
	}
	// A registry given apart wins over the bundled one.
	if st, err = s.Import(ctx, admin, bundleOf(t, licenseDoc(t, payload("lic-3", 10)), registryDoc(t, 3)), registryDoc(t, 5)); err != nil || st.RegistryVersion != 5 {
		t.Fatalf("registry apart: %+v %v", st, err)
	}
	// An older bundled registry is refused as any older registry.
	_, err = s.Import(ctx, admin, bundleOf(t, licenseDoc(t, payload("lic-4", 10)), registryDoc(t, 4)), nil)
	refused(t, err, ReasonRollback)
}
