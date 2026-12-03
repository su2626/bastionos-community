// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import "slices"

// Feature is an Enterprise function of the core (ADR-0098). The edition of
// a license opens it; the license does not list features.
type Feature string

// Enterprise features, by the first edition that opens them.
const (
	// Basic.
	FeatureSSO            Feature = "sso"
	FeatureCustomRoles    Feature = "custom-roles"
	FeatureOracle         Feature = "oracle"
	FeatureSQLServer      Feature = "sqlserver"
	FeatureRemoteGateways Feature = "remote-gateways"
	FeatureSIEMExport     Feature = "siem-export"
	FeatureRADIUS         Feature = "radius"
	FeatureSCIM           Feature = "scim"
	// FeatureBranding is the interface in the customer's colours: name,
	// logo, favicon, accent, sign-in page and banner (ADR-0104).
	FeatureBranding Feature = "branding"
	// Standard.
	FeatureMultiOrg      Feature = "multi-org"
	FeatureSupervision   Feature = "supervision"
	FeatureLongRetention Feature = "long-retention"
	FeatureActivePassive Feature = "ha-active-passive"
	// FeatureSMSAlerts: security alerts by SMS (ADR-0101).
	FeatureSMSAlerts Feature = "sms-alerts"
	// Ultimate.
	FeatureActiveActive Feature = "ha-active-active"
)

// featureEdition is the first edition opening each feature.
var featureEdition = map[Feature]Edition{
	FeatureSSO:            EditionBasic,
	FeatureCustomRoles:    EditionBasic,
	FeatureOracle:         EditionBasic,
	FeatureSQLServer:      EditionBasic,
	FeatureRemoteGateways: EditionBasic,
	FeatureSIEMExport:     EditionBasic,
	FeatureRADIUS:         EditionBasic,
	FeatureSCIM:           EditionBasic,
	FeatureBranding:       EditionBasic,
	FeatureMultiOrg:       EditionStandard,
	FeatureSupervision:    EditionStandard,
	FeatureLongRetention:  EditionStandard,
	FeatureActivePassive:  EditionStandard,
	FeatureSMSAlerts:      EditionStandard,
	FeatureActiveActive:   EditionUltimate,
}

// FeatureEdition is the first edition that opens f, and false for an
// unknown feature.
func FeatureEdition(f Feature) (Edition, bool) {
	e, ok := featureEdition[f]
	return e, ok
}

// Opens reports whether edition e opens feature f.
func (e Edition) Opens(f Feature) bool {
	min, ok := featureEdition[f]
	return ok && e.AtLeast(min)
}

// Features lists, sorted, the features edition e opens.
func Features(e Edition) []Feature {
	out := []Feature{}
	for f := range featureEdition {
		if e.Opens(f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}
