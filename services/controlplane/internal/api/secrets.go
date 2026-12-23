// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// secretsUnavailable answers when OpenBao is not configured or failed: the
// secret was not stored (or not removed) and the request can be retried.
func secretsUnavailable() apigen.UnavailableApplicationProblemPlusJSONResponse {
	return apigen.UnavailableApplicationProblemPlusJSONResponse(newProblem(http.StatusServiceUnavailable, "SECRETS_UNAVAILABLE",
		"Secret store unavailable", "OpenBao is not configured or did not answer; nothing was changed. Retry later."))
}

// SetAccountSecret implements PUT /orgs/{orgId}/accounts/{accountId}/secret.
func (s *Server) SetAccountSecret(ctx context.Context, req apigen.SetAccountSecretRequestObject) (apigen.SetAccountSecretResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.SetAccountSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetAccountSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Vault == nil:
		return apigen.SetAccountSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	if _, token := tokenUser(ctx); token {
		a, err := s.Inventory.GetAccount(ctx, req.OrgId, req.AccountId)
		if errors.Is(err, iam.ErrNotFound) {
			return nf, nil
		} else if err != nil {
			return nil, err
		}
		if tokenReplacesSecret(ctx, a.HasSecret) {
			return apigen.SetAccountSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(replaceSecretDetail)}, nil
		}
	}
	sec := inventory.Secret{Password: deref(req.Body.Password), PrivateKey: deref(req.Body.PrivateKey), Passphrase: deref(req.Body.Passphrase),
		Token: deref(req.Body.Token), CACertificate: deref(req.Body.CaCertificate)}
	_, err = s.Inventory.SetSecret(ctx, s.Vault, req.OrgId, req.AccountId, sec)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrRotationOpen):
		return apigen.SetAccountSecret409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: rotationInProgress()}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetAccountSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A password account takes password; an ssh_key account takes private_key, a key that parses, and its passphrase when it is encrypted; a token account takes token, without spaces, and optionally ca_certificate, PEM certificates.")}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "storing an account secret failed", "account", req.AccountId.String(), "error", err)
		return apigen.SetAccountSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	s.rotateServiceAccount(ctx, req.OrgId, req.AccountId, c.user)
	return apigen.SetAccountSecret204Response{}, nil
}

// rotateServiceAccount asks, when account is a service account, for the
// rotation of the secret user just stored or made it use (ADR-0153): the
// secret a person typed is never the one in use for long. The secret is
// stored either way; a rotation that cannot be asked for is logged, and the
// next pass tries again.
func (s *Server) rotateServiceAccount(ctx context.Context, org, account uuid.UUID, user iam.User) {
	if s.Connections == nil {
		return
	}
	if err := s.Connections.RotateServiceAccount(ctx, org, account, user, connect.ServiceRotationStored); err != nil {
		s.Log.WarnContext(ctx, "the rotation of a service account was not asked for", "account", account.String(), "error", err)
	}
}

// DeleteAccountSecret implements DELETE /orgs/{orgId}/accounts/{accountId}/secret.
func (s *Server) DeleteAccountSecret(ctx context.Context, req apigen.DeleteAccountSecretRequestObject) (apigen.DeleteAccountSecretResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.DeleteAccountSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteAccountSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Vault == nil:
		return apigen.DeleteAccountSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	_, err = s.Inventory.DeleteSecret(ctx, s.Vault, req.OrgId, req.AccountId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrRotationOpen):
		return apigen.DeleteAccountSecret409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: rotationInProgress()}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "removing an account secret failed", "account", req.AccountId.String(), "error", err)
		return apigen.DeleteAccountSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAccountSecret204Response{}, nil
}
