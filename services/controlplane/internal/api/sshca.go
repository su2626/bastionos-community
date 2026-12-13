// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/sshca"
)

// SSHCAs keeps the SSH certificate authority of each organization
// (openbao.Client, ADR-0120).
type SSHCAs interface {
	SSHAuthorityOf(ctx context.Context, org string) (openbao.SSHAuthority, error)
	EnsureSSHAuthority(ctx context.Context, org string) (openbao.SSHAuthority, bool, error)
}

func toAPISSHAuthority(org string, a openbao.SSHAuthority) apigen.SSHCertificateAuthority {
	return apigen.SSHCertificateAuthority{PublicKey: a.PublicKey, Sha256: a.SHA256, SetupScript: sshca.SetupScript(org, a.PublicKey)}
}

func sshCAUnavailable() apigen.UnavailableApplicationProblemPlusJSONResponse {
	return apigen.UnavailableApplicationProblemPlusJSONResponse(newProblem(http.StatusServiceUnavailable, "UNAVAILABLE",
		"SSH authority unavailable", "OpenBao or its SSH mount for SSH certificates (BASTION_OPENBAO_SSH_MOUNT) is not configured, or did not answer."))
}

// GetSSHCertificateAuthority implements GET /orgs/{orgId}/ssh-ca.
func (s *Server) GetSSHCertificateAuthority(ctx context.Context, req apigen.GetSSHCertificateAuthorityRequestObject) (apigen.GetSSHCertificateAuthorityResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetSSHCertificateAuthority404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetSSHCertificateAuthority403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if s.SSHCAs == nil {
		return apigen.GetSSHCertificateAuthority503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	org := req.OrgId.String()
	a, err := s.SSHCAs.SSHAuthorityOf(ctx, org)
	switch {
	case errors.Is(err, openbao.ErrNoSSHAuthority):
		return nf, nil
	case err != nil:
		s.Log.WarnContext(ctx, "SSH certificate authority unavailable", "org_id", org, "error", err.Error())
		return apigen.GetSSHCertificateAuthority503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	return apigen.GetSSHCertificateAuthority200JSONResponse(toAPISSHAuthority(org, a)), nil
}

// SetUpSSHCertificateAuthority implements POST /orgs/{orgId}/ssh-ca.
func (s *Server) SetUpSSHCertificateAuthority(ctx context.Context, req apigen.SetUpSSHCertificateAuthorityRequestObject) (apigen.SetUpSSHCertificateAuthorityResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.SetUpSSHCertificateAuthority404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.SetUpSSHCertificateAuthority403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if s.SSHCAs == nil {
		return apigen.SetUpSSHCertificateAuthority503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	org := req.OrgId.String()
	// Once OpenBao has answered, the new authority is recorded even if the
	// client goes away.
	a, created, err := s.SSHCAs.EnsureSSHAuthority(ctx, org)
	if err != nil {
		s.Log.WarnContext(ctx, "SSH certificate authority unavailable", "org_id", org, "error", err.Error())
		return apigen.SetUpSSHCertificateAuthority503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	if created {
		if err := s.Inventory.SSHAuthorityCreated(context.WithoutCancel(ctx), req.OrgId, a.SHA256); err != nil {
			return nil, err
		}
	}
	out := toAPISSHAuthority(org, a)
	out.Created = &created
	return apigen.SetUpSSHCertificateAuthority200JSONResponse(out), nil
}

// GetSSHCertificateAuthoritySetup implements GET /ssh-ca/{orgId}/setup.sh,
// without a session: the script holds the public key only.
func (s *Server) GetSSHCertificateAuthoritySetup(ctx context.Context, req apigen.GetSSHCertificateAuthoritySetupRequestObject) (apigen.GetSSHCertificateAuthoritySetupResponseObject, error) {
	if s.SSHCAs == nil {
		return apigen.GetSSHCertificateAuthoritySetup503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	org := req.OrgId.String()
	a, err := s.SSHCAs.SSHAuthorityOf(ctx, org)
	switch {
	case errors.Is(err, openbao.ErrNoSSHAuthority):
		return apigen.GetSSHCertificateAuthoritySetup404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		s.Log.WarnContext(ctx, "SSH certificate authority unavailable", "org_id", org, "error", err.Error())
		return apigen.GetSSHCertificateAuthoritySetup503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: sshCAUnavailable()}, nil
	}
	noStore := "no-store"
	return apigen.GetSSHCertificateAuthoritySetup200TextResponse{Body: sshca.SetupScript(org, a.PublicKey),
		Headers: apigen.GetSSHCertificateAuthoritySetup200ResponseHeaders{CacheControl: &noStore}}, nil
}
