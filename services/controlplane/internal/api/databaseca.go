// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// DatabaseCAs keeps the authority of each database's client certificates
// (openbao.Client, ADR-0091).
type DatabaseCAs interface {
	Issuer(ctx context.Context, name string) (openbao.Authority, error)
	EnsureIssuer(ctx context.Context, name, commonName string) (openbao.Authority, bool, error)
	DeleteIssuer(ctx context.Context, name string) error
}

func toAPIAuthority(a openbao.Authority) apigen.DatabaseClientCA {
	return apigen.DatabaseClientCA{Certificate: a.Certificate, Sha256: a.SHA256, NotAfter: a.NotAfter}
}

func caUnavailable() apigen.UnavailableApplicationProblemPlusJSONResponse {
	return apigen.UnavailableApplicationProblemPlusJSONResponse(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE",
		"Authority unavailable", "OpenBao or its PKI mount for database client certificates (BASTION_OPENBAO_PKI_MOUNT) is not configured, or did not answer."))
}

// authorityName names the asset's issuer in its subject.
func authorityName(asset string) string {
	cn := "BastionOS database " + asset
	if len(cn) > 64 {
		cn = cn[:64]
		// Never cut a UTF-8 sequence.
		for len(cn) > 0 && cn[len(cn)-1]&0xc0 == 0x80 {
			cn = cn[:len(cn)-1]
		}
		if len(cn) > 0 && cn[len(cn)-1] >= 0xc0 {
			cn = cn[:len(cn)-1]
		}
	}
	return cn
}

// GetAssetClientCA implements GET /orgs/{orgId}/assets/{assetId}/client-ca.
func (s *Server) GetAssetClientCA(ctx context.Context, req apigen.GetAssetClientCARequestObject) (apigen.GetAssetClientCAResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetAssetClientCA404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAssetClientCA403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	// The asset is the organization's: its ID alone names no authority.
	if _, err := s.Inventory.GetAsset(ctx, req.OrgId, req.AssetId); errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	if s.DatabaseCAs == nil {
		return apigen.GetAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	}
	a, err := s.DatabaseCAs.Issuer(ctx, openbao.AssetIssuer(req.AssetId.String()))
	switch {
	case errors.Is(err, openbao.ErrNoIssuer):
		return nf, nil
	case err != nil:
		s.Log.WarnContext(ctx, "database client authority unavailable", "asset", req.AssetId.String(), "error", err.Error())
		return apigen.GetAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	}
	return apigen.GetAssetClientCA200JSONResponse(toAPIAuthority(a)), nil
}

// SetUpAssetClientCA implements POST /orgs/{orgId}/assets/{assetId}/client-ca.
func (s *Server) SetUpAssetClientCA(ctx context.Context, req apigen.SetUpAssetClientCARequestObject) (apigen.SetUpAssetClientCAResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.SetUpAssetClientCA404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetUpAssetClientCA403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	asset, err := s.Inventory.GetAsset(ctx, req.OrgId, req.AssetId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	if !asset.TakesCertificates() {
		return apigen.SetUpAssetClientCA409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CERTIFICATES_UNSUPPORTED",
			"This asset accepts none of PostgreSQL, MySQL, MongoDB and Redis, whose servers take client certificates")}, nil
	}
	if s.DatabaseCAs == nil {
		return apigen.SetUpAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	}
	var a openbao.Authority
	var created bool
	// Once OpenBao has answered, its change is recorded even if the client
	// goes away.
	err = s.Inventory.AuthorityChanged(context.WithoutCancel(ctx), req.OrgId, req.AssetId, func(string) (string, bool, error) {
		var err error
		a, created, err = s.DatabaseCAs.EnsureIssuer(ctx, openbao.AssetIssuer(req.AssetId.String()), authorityName(asset.Name))
		if err != nil {
			return "", false, errAuthority{err}
		}
		return a.SHA256, created, nil
	})
	var ae errAuthority
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.As(err, &ae):
		s.Log.WarnContext(ctx, "database client authority unavailable", "asset", req.AssetId.String(), "error", ae.err.Error())
		return apigen.SetUpAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	out := toAPIAuthority(a)
	out.Created = &created
	return apigen.SetUpAssetClientCA200JSONResponse(out), nil
}

// DeleteAssetClientCA implements DELETE /orgs/{orgId}/assets/{assetId}/client-ca.
func (s *Server) DeleteAssetClientCA(ctx context.Context, req apigen.DeleteAssetClientCARequestObject) (apigen.DeleteAssetClientCAResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.DeleteAssetClientCA404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteAssetClientCA403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if s.DatabaseCAs == nil {
		return apigen.DeleteAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	}
	name := openbao.AssetIssuer(req.AssetId.String())
	err = s.Inventory.AuthorityChanged(context.WithoutCancel(ctx), req.OrgId, req.AssetId, func(string) (string, bool, error) {
		_, err := s.DatabaseCAs.Issuer(ctx, name)
		gone := errors.Is(err, openbao.ErrNoIssuer)
		if err != nil && !gone {
			return "", false, errAuthority{err}
		}
		// Also when the authority is gone: its key may have stayed, a
		// removal having failed between the two.
		if err := s.DatabaseCAs.DeleteIssuer(ctx, name); err != nil {
			return "", false, errAuthority{err}
		}
		return "", !gone, nil
	})
	var ae errAuthority
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.As(err, &ae):
		s.Log.WarnContext(ctx, "database client authority unavailable", "asset", req.AssetId.String(), "error", ae.err.Error())
		return apigen.DeleteAssetClientCA503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: caUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAssetClientCA204Response{}, nil
}

// errAuthority is an OpenBao failure inside AuthorityChanged.
type errAuthority struct{ err error }

func (e errAuthority) Error() string { return e.err.Error() }

// dropAuthority removes a deleted asset's authority; a failure leaves an
// authority that no asset names, which signs nothing more.
func (s *Server) dropAuthority(ctx context.Context, asset uuid.UUID) {
	if s.DatabaseCAs == nil {
		return
	}
	if err := s.DatabaseCAs.DeleteIssuer(context.WithoutCancel(ctx), openbao.AssetIssuer(asset.String())); err != nil {
		s.Log.WarnContext(ctx, "the authority of a deleted asset was not removed", "asset", asset.String(), "error", err.Error())
	}
}
