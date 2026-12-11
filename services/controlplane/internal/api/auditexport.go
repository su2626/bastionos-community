// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auditexport"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// The audit export (ADR-0050): installation-level destinations, chosen by
// the installation's administrators.

func (s *Server) auditExportCaller(ctx context.Context, perm authz.Permission) (bool, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return false, err
	}
	return c.installer.Has(perm), nil
}

func toAPIAuditDestination(d auditexport.Destination) apigen.AuditDestination {
	cats := make([]apigen.AuditCategory, len(d.Categories))
	for i, c := range d.Categories {
		cats[i] = apigen.AuditCategory(c)
	}
	return apigen.AuditDestination{
		Id: d.ID, Name: d.Name, Kind: apigen.AuditDestinationKind(d.Kind), Endpoint: d.Endpoint, SourceOrgId: d.SourceOrg,
		Categories: cats, Auth: apigen.AuditDestinationAuth(d.Auth), Username: d.Username, HasSecret: d.HasSecret,
		Tenant: d.Tenant, Index: d.Index, CaPem: d.CAPEM, Status: apigen.AuditDestinationStatus(d.Status), StartAt: d.StartAt,
		Delivered: int(d.Delivered), Backlog: int(d.Backlog), LastDeliveryAt: d.LastDeliveryAt, LastError: d.LastError,
		LastErrorAt: d.LastErrorAt, FailingSince: d.FailingSince, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
		ClientCertificate: toAPIClientCert(d.ClientCert),
	}
}

func toAPIClientCert(c *auditexport.ClientCert) *apigen.AuditDestinationClientCertificate {
	if c == nil {
		return nil
	}
	return &apigen.AuditDestinationClientCertificate{Subject: c.Subject, Issuer: c.Issuer, NotAfter: c.NotAfter, Sha256: c.SHA256}
}

func categories(in *[]apigen.AuditCategory) *[]string {
	if in == nil {
		return nil
	}
	out := make([]string, len(*in))
	for i, c := range *in {
		out[i] = string(c)
	}
	return &out
}

func strOf[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

const auditDestinationInvalid = "Invalid destination: an https:// base URL (http:// on loopback only) for Loki, Elasticsearch " +
	"and OpenSearch, host:port for Syslog (over TLS, no credentials); basic needs a username; an index in lower case; " +
	"a tenant for Loki only; trusted certificates in PEM; an existing organization. The address may not be link-local, " +
	"a cloud metadata address or a service of BastionOS itself (its database, OpenBao, cache, message bus, object storage, " +
	"gateways, console, modules, or BASTION_TARGET_DENY)."

// ListAuditDestinations implements GET /audit-destinations.
func (s *Server) ListAuditDestinations(ctx context.Context, _ apigen.ListAuditDestinationsRequestObject) (apigen.ListAuditDestinationsResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.ListAuditDestinations403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	list, err := s.auditExport().List(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.AuditDestinationList{Items: make([]apigen.AuditDestination, len(list))}
	for i, d := range list {
		out.Items[i] = toAPIAuditDestination(d)
	}
	return apigen.ListAuditDestinations200JSONResponse(out), nil
}

// CreateAuditDestination implements POST /audit-destinations.
func (s *Server) CreateAuditDestination(ctx context.Context, req apigen.CreateAuditDestinationRequestObject) (apigen.CreateAuditDestinationResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.CreateAuditDestination403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	kind := string(b.Kind)
	d, err := s.auditExport().Create(ctx, auditexport.Input{
		Name: &b.Name, Kind: &kind, Endpoint: &b.Endpoint, SourceOrg: b.SourceOrgId, Categories: categories(b.Categories),
		Auth: strOf(b.Auth), Username: b.Username, Tenant: b.Tenant, Index: b.Index, CAPEM: b.CaPem, Status: strOf(b.Status),
		FromStart: b.FromStart != nil && *b.FromStart,
	})
	switch {
	case errors.Is(err, auditexport.ErrConflict):
		return apigen.CreateAuditDestination409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"AUDIT_DESTINATION_NAME_TAKEN", "Another destination has this name")}, nil
	case errors.Is(err, auditexport.ErrInvalid):
		return apigen.CreateAuditDestination400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(auditDestinationInvalid)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateAuditDestination201JSONResponse(toAPIAuditDestination(d)), nil
}

// GetAuditDestination implements GET /audit-destinations/{destinationId}.
func (s *Server) GetAuditDestination(ctx context.Context, req apigen.GetAuditDestinationRequestObject) (apigen.GetAuditDestinationResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetAuditDestination403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	d, err := s.auditExport().Get(ctx, req.DestinationId)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.GetAuditDestination404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.GetAuditDestination200JSONResponse(toAPIAuditDestination(d)), nil
}

// UpdateAuditDestination implements PATCH /audit-destinations/{destinationId}.
func (s *Server) UpdateAuditDestination(ctx context.Context, req apigen.UpdateAuditDestinationRequestObject) (apigen.UpdateAuditDestinationResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.UpdateAuditDestination403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	d, err := s.auditExport().Update(ctx, req.DestinationId, auditexport.Input{
		Name: b.Name, Kind: strOf(b.Kind), Endpoint: b.Endpoint, SourceOrg: b.SourceOrgId, AllOrgs: b.AllOrganizations != nil && *b.AllOrganizations,
		Categories: categories(b.Categories), Auth: strOf(b.Auth), Username: b.Username, Tenant: b.Tenant, Index: b.Index,
		CAPEM: b.CaPem, Status: strOf(b.Status),
	})
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.UpdateAuditDestination404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, auditexport.ErrConflict):
		return apigen.UpdateAuditDestination409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"AUDIT_DESTINATION_NAME_TAKEN", "Another destination has this name")}, nil
	case errors.Is(err, auditexport.ErrInvalid):
		return apigen.UpdateAuditDestination400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(auditDestinationInvalid)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateAuditDestination200JSONResponse(toAPIAuditDestination(d)), nil
}

// DeleteAuditDestination implements DELETE /audit-destinations/{destinationId}.
func (s *Server) DeleteAuditDestination(ctx context.Context, req apigen.DeleteAuditDestinationRequestObject) (apigen.DeleteAuditDestinationResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.DeleteAuditDestination403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.auditExport().Delete(ctx, req.DestinationId)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.DeleteAuditDestination404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAuditDestination204Response{}, nil
}

// SetAuditDestinationSecret implements PUT /audit-destinations/{destinationId}/secret.
func (s *Server) SetAuditDestinationSecret(ctx context.Context, req apigen.SetAuditDestinationSecretRequestObject) (apigen.SetAuditDestinationSecretResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetAuditDestinationSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	secret := ""
	if req.Body.Secret != nil {
		secret = *req.Body.Secret
	}
	err = s.auditExport().SetSecret(ctx, req.DestinationId, secret)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.SetAuditDestinationSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, auditexport.ErrInvalid):
		return apigen.SetAuditDestinationSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A secret of at most 4096 printable characters, for a destination with authentication.")}, nil
	case errors.Is(err, auditexport.ErrVaultUnavailable):
		s.Log.Error("storing an audit export secret failed", "error", err.Error())
		return apigen.SetAuditDestinationSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetAuditDestinationSecret204Response{}, nil
}

// SetAuditDestinationClientCertificate implements PUT /audit-destinations/{destinationId}/client-certificate.
func (s *Server) SetAuditDestinationClientCertificate(ctx context.Context, req apigen.SetAuditDestinationClientCertificateRequestObject) (apigen.SetAuditDestinationClientCertificateResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetAuditDestinationClientCertificate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	key := ""
	if req.Body.KeyPem != nil {
		key = *req.Body.KeyPem
	}
	d, err := s.auditExport().SetClientCertificate(ctx, req.DestinationId, req.Body.CertificatePem, key)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.SetAuditDestinationClientCertificate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, auditexport.ErrInvalid):
		return apigen.SetAuditDestinationClientCertificate400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A PEM certificate chain, the certificate first, and its PEM private key; the certificate must be valid now and allow client authentication.")}, nil
	case errors.Is(err, auditexport.ErrVaultUnavailable):
		s.Log.Error("storing an audit export client key failed", "error", err.Error())
		return apigen.SetAuditDestinationClientCertificate503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetAuditDestinationClientCertificate200JSONResponse(toAPIAuditDestination(d)), nil
}

// RemoveAuditDestinationClientCertificate implements DELETE /audit-destinations/{destinationId}/client-certificate.
func (s *Server) RemoveAuditDestinationClientCertificate(ctx context.Context, req apigen.RemoveAuditDestinationClientCertificateRequestObject) (apigen.RemoveAuditDestinationClientCertificateResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.RemoveAuditDestinationClientCertificate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	d, err := s.auditExport().RemoveClientCertificate(ctx, req.DestinationId)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.RemoveAuditDestinationClientCertificate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.RemoveAuditDestinationClientCertificate200JSONResponse(toAPIAuditDestination(d)), nil
}

// TestAuditDestination implements POST /audit-destinations/{destinationId}/test.
func (s *Server) TestAuditDestination(ctx context.Context, req apigen.TestAuditDestinationRequestObject) (apigen.TestAuditDestinationResponseObject, error) {
	ok, err := s.auditExportCaller(ctx, authz.InstallAuditExportWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.TestAuditDestination403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.auditExport().Test(ctx, req.DestinationId)
	switch {
	case errors.Is(err, auditexport.ErrNotFound):
		return apigen.TestAuditDestination404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		msg := err.Error()
		if len(msg) > 1000 {
			msg = msg[:1000]
		}
		return apigen.TestAuditDestination200JSONResponse{Delivered: false, Error: &msg}, nil
	}
	return apigen.TestAuditDestination200JSONResponse{Delivered: true}, nil
}
