// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/auditexport"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/scim"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

// The Community build holds no implementation of the Enterprise functions
// (ADR-0098): their extension points stay nil. Reads then answer as for an
// installation that never configured them (empty lists, not found), and
// the edition gate refuses every change (featureClosed), whatever the
// license says: the license opens a function, the build must also hold it.

// built reports whether this build holds feature f's implementation.
func (s *Server) built(f license.Feature) bool {
	switch f {
	case license.FeatureSSO:
		return s.SSO != nil
	case license.FeatureSCIM:
		return s.SCIM != nil && s.SSO != nil
	case license.FeatureSMSAlerts:
		return s.SMSAlerts != nil
	case license.FeatureBranding:
		return s.Branding != nil
	case license.FeatureCustomRoles:
		return s.CustomRoles != nil
	case license.FeatureSupervision:
		return s.SupervisionLinks != nil
	case license.FeatureSIEMExport:
		return s.AuditExport != nil
	case license.FeatureRemoteGateways:
		return s.RemoteGateways
	case license.FeatureOracle, license.FeatureSQLServer:
		return s.DatabaseProtocols
	case license.FeatureRADIUS:
		return s.RADIUS != nil && s.RADIUS.Send != nil
	case license.FeatureMultiOrg:
		return s.Organizations != nil
	case license.FeatureActivePassive, license.FeatureActiveActive:
		return s.HA != nil
	}
	return true
}

// sso is the build's single sign-on, or none.
func (s *Server) sso() sso.Service {
	if s.SSO == nil {
		return noSSO{}
	}
	return s.SSO
}

// scim is the build's SCIM tokens, or none.
func (s *Server) scim() scim.Tokens {
	if s.SCIM == nil {
		return noSCIM{}
	}
	return s.SCIM
}

// auditExport is the build's audit export, or none.
func (s *Server) auditExport() auditexport.Service {
	if s.AuditExport == nil {
		return noAuditExport{}
	}
	return s.AuditExport
}

// noAuditExport is the audit export in the Community build: no
// destination.
type noAuditExport struct{}

func (noAuditExport) List(context.Context) ([]auditexport.Destination, error) { return nil, nil }
func (noAuditExport) Get(context.Context, uuid.UUID) (auditexport.Destination, error) {
	return auditexport.Destination{}, auditexport.ErrNotFound
}
func (noAuditExport) Create(context.Context, auditexport.Input) (auditexport.Destination, error) {
	return auditexport.Destination{}, auditexport.ErrNotFound
}
func (noAuditExport) Update(context.Context, uuid.UUID, auditexport.Input) (auditexport.Destination, error) {
	return auditexport.Destination{}, auditexport.ErrNotFound
}
func (noAuditExport) Delete(context.Context, uuid.UUID) error { return auditexport.ErrNotFound }
func (noAuditExport) SetSecret(context.Context, uuid.UUID, string) error {
	return auditexport.ErrNotFound
}
func (noAuditExport) SetClientCertificate(context.Context, uuid.UUID, string, string) (auditexport.Destination, error) {
	return auditexport.Destination{}, auditexport.ErrNotFound
}
func (noAuditExport) RemoveClientCertificate(context.Context, uuid.UUID) (auditexport.Destination, error) {
	return auditexport.Destination{}, auditexport.ErrNotFound
}
func (noAuditExport) Test(context.Context, uuid.UUID) error { return auditexport.ErrNotFound }

// noSSO is single sign-on in the Community build: no provider.
type noSSO struct{}

func (noSSO) PublicURL() string                                     { return "" }
func (noSSO) RedirectURI() string                                   { return "" }
func (noSSO) SAMLACSURL() string                                    { return "" }
func (noSSO) SAMLEntityID(uuid.UUID) string                         { return "" }
func (noSSO) SPMetadata(context.Context, uuid.UUID) ([]byte, error) { return nil, sso.ErrNotFound }
func (noSSO) Create(context.Context, uuid.UUID, sso.Config) (sso.Provider, error) {
	return sso.Provider{}, sso.ErrUnavailable
}
func (noSSO) Get(context.Context, uuid.UUID, uuid.UUID) (sso.Provider, error) {
	return sso.Provider{}, iam.ErrNotFound
}
func (noSSO) List(context.Context, uuid.UUID) ([]sso.Provider, error) { return nil, nil }
func (noSSO) Update(context.Context, uuid.UUID, uuid.UUID, sso.Config) (sso.Provider, error) {
	return sso.Provider{}, iam.ErrNotFound
}
func (noSSO) Delete(context.Context, uuid.UUID, uuid.UUID) error { return iam.ErrNotFound }
func (noSSO) SetClientSecret(context.Context, uuid.UUID, uuid.UUID, string) error {
	return iam.ErrNotFound
}
func (noSSO) Mappings(context.Context, uuid.UUID, uuid.UUID) ([]sso.Mapping, error) {
	return nil, iam.ErrNotFound
}
func (noSSO) SetMappings(context.Context, uuid.UUID, uuid.UUID, []sso.Mapping) error {
	return iam.ErrNotFound
}
func (noSSO) Test(context.Context, uuid.UUID, uuid.UUID) (sso.Endpoints, error) {
	return sso.Endpoints{}, iam.ErrNotFound
}
func (noSSO) LoginProviders(context.Context) ([]sso.LoginProvider, error) { return nil, nil }
func (noSSO) RelayLoginProviders(context.Context, uuid.UUID, uuid.UUID) ([]sso.LoginProvider, error) {
	return nil, nil
}
func (noSSO) Start(context.Context, uuid.UUID, string, *sso.Relay) (sso.Started, error) {
	return sso.Started{}, sso.ErrUnavailable
}
func (noSSO) ParkSAMLResponse(context.Context, string, string) error { return sso.ErrUnavailable }
func (noSSO) Finish(context.Context, string, string, string, *sso.Relay) (sso.Result, error) {
	return sso.Result{}, &sso.Refusal{Reason: sso.RefusedUnavailable}
}
func (noSSO) Owns(context.Context, uuid.UUID) (bool, error) { return false, nil }
func (noSSO) Check(context.Context, uuid.UUID) error        { return nil }

// noSCIM is SCIM in the Community build: no token.
type noSCIM struct{}

func (noSCIM) Token(context.Context, uuid.UUID, uuid.UUID) (scim.TokenStatus, error) {
	return scim.TokenStatus{}, nil
}
func (noSCIM) IssueToken(context.Context, uuid.UUID, uuid.UUID, iam.User) (string, error) {
	return "", scim.ErrNotFound
}
func (noSCIM) RevokeToken(context.Context, uuid.UUID, uuid.UUID) error { return scim.ErrNotFound }
