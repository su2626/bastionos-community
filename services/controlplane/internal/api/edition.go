// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
)

// FeatureGate tells whether the installation's license opens an Enterprise
// feature now (ADR-0098): the licensing store.
type FeatureGate interface {
	Opens(ctx context.Context, f license.Feature) (bool, error)
}

// editionFeature is the Enterprise feature an operation changes, from its
// x-bastionos-edition-feature extension: "" for none.
func editionFeature(op *openapi3.Operation) license.Feature {
	f, _ := op.Extensions["x-bastionos-edition-feature"].(string)
	return license.Feature(f)
}

// featureClosed is the EDITION_REQUIRED problem when the license does not
// open f now, nil otherwise. Without a gate (no database, tests of the API
// alone) every feature is open: service.Setup always sets one.
//
// A closed feature refuses new configuration and new actions only. What
// exists keeps working and stays readable: open sessions, audit, recordings
// and data are never touched (ADR-0098 §2).
func (s *Server) featureClosed(ctx context.Context, f license.Feature) (*apigen.Problem, error) {
	if f == "" {
		return nil, nil
	}
	// The Community build holds no Enterprise implementation: the license
	// cannot open what is not there (ADR-0098).
	if !s.built(f) {
		p := editionRequired(f)
		d := "This build is Community: it holds no implementation of this function. Install the Enterprise build " +
			"(bastionos upgrade --edition enterprise) with a license that opens it. What exists keeps working."
		p.Detail = &d
		return &p, nil
	}
	if s.Features == nil {
		return nil, nil
	}
	open, err := s.Features.Opens(ctx, f)
	if err != nil || open {
		return nil, err
	}
	p := editionRequired(f)
	return &p, nil
}

func editionRequired(f license.Feature) apigen.Problem {
	ed, _ := license.FeatureEdition(f)
	p := newProblem(http.StatusForbidden, "EDITION_REQUIRED", "Edition required",
		"The license does not open this function now: it needs the "+string(ed)+" edition or above. What exists keeps working.")
	fs, es := string(f), string(ed)
	p.Feature, p.Edition = &fs, &es
	return p
}

// assetFeature is the Enterprise feature a platform or protocol needs
// (ADR-0098): Oracle and SQL Server.
func assetFeature(name string) license.Feature {
	switch name {
	case "oracle":
		return license.FeatureOracle
	case "sqlserver":
		return license.FeatureSQLServer
	}
	return ""
}

// assetClosed is EDITION_REQUIRED when an asset is set to a platform or a
// protocol the license does not open. Changing anything else of an existing
// Oracle or SQL Server asset (its name, disabling it) stays possible.
func (s *Server) assetClosed(ctx context.Context, platform *string, protocols *[]apigen.Protocol) (*apigen.Problem, error) {
	var names []string
	if platform != nil {
		names = append(names, *platform)
	}
	if protocols != nil {
		for _, p := range *protocols {
			names = append(names, p.Name)
		}
	}
	for _, n := range names {
		if p, err := s.featureClosed(ctx, assetFeature(n)); p != nil || err != nil {
			return p, err
		}
	}
	return nil, nil
}

// ssoClosed is "EDITION_REQUIRED", the code a single sign-on redirect
// brings back to the login page, while the license does not open single
// sign-on. Local accounts, with their password and second factor, and
// directory (LDAP) logins are never refused for the edition: an
// administrator can still sign in and give users a local password.
func (s *Server) ssoClosed(ctx context.Context) (string, error) {
	p, err := s.featureClosed(ctx, license.FeatureSSO)
	if err != nil || p == nil {
		return "", err
	}
	return p.Code, nil
}

// disableOnly tells whether r is a PATCH whose body only sets status to
// disabled. Such an update passes a closed edition gate, so that an
// administrator can still switch off a connector, a relay, an identity
// provider or an audit destination after the license stops opening it.
// The body is left for the next reader.
func disableOnly(r *http.Request) (bool, error) {
	if r.Method != http.MethodPatch || r.Body == nil || r.Body == http.NoBody {
		return false, nil
	}
	b, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(b, &body) != nil || len(body) != 1 {
		return false, nil
	}
	var status string
	return json.Unmarshal(body["status"], &status) == nil && status == "disabled", nil
}
