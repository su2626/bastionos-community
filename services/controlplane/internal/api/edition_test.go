// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"testing"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
)

// TestEditionFeaturesAreKnown: every operation marked with an Enterprise
// feature names one the license knows, and only changes are marked: what
// exists stays readable (ADR-0098).
func TestEditionFeaturesAreKnown(t *testing.T) {
	spec, err := apigen.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			f := editionFeature(op)
			if f == "" {
				continue
			}
			n++
			if _, ok := license.FeatureEdition(f); !ok {
				t.Errorf("%s %s: unknown feature %q", method, path, f)
			}
			if method == "GET" {
				t.Errorf("%s %s: a read is never refused for the edition", method, path)
			}
		}
	}
	if n == 0 {
		t.Fatal("no operation marked")
	}
}
