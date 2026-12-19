// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Reusable accounts (ADR-0028) and the organization-wide account list.

func toAPITemplate(t inventory.Template) apigen.AccountTemplate {
	return apigen.AccountTemplate{
		Id: t.ID, OrgId: t.OrgID, Name: t.Name, Username: t.Username, CredentialType: apigen.CredentialType(t.CredentialType),
		Privileged: t.Privileged, Description: t.Description, HasSecret: t.HasSecret, SecretUpdatedAt: t.SecretUpdatedAt,
		Status: apigen.OrganizationStatus(t.Status), Accounts: t.Accounts, Following: t.Following,
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
}

func templateNotFound() apigen.NotFoundApplicationProblemPlusJSONResponse { return notFound() }

// ListOrgAccounts implements GET /orgs/{orgId}/accounts.
func (s *Server) ListOrgAccounts(ctx context.Context, req apigen.ListOrgAccountsRequestObject) (apigen.ListOrgAccountsResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListOrgAccounts404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListOrgAccounts403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListOrgAccounts400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	f := inventory.AccountFilter{NodeID: idOrNil(req.Params.NodeId), Template: idOrNil(req.Params.TemplateId), Q: deref(req.Params.Q)}
	accounts, next, err := s.Inventory.ListOrgAccounts(ctx, req.OrgId, f, p)
	if err != nil {
		return nil, err
	}
	out := apigen.OrgAccountPage{Items: []apigen.OrgAccount{}}
	for _, a := range accounts {
		x := toAPIAccount(a.Account)
		out.Items = append(out.Items, apigen.OrgAccount{
			Id: x.Id, OrgId: x.OrgId, AssetId: x.AssetId, AssetName: a.AssetName, Username: x.Username, CredentialType: x.CredentialType,
			Privileged: x.Privileged, Description: x.Description, HasSecret: x.HasSecret, SecretUpdatedAt: x.SecretUpdatedAt,
			TemplateId: x.TemplateId, SecretFromTemplate: x.SecretFromTemplate, Status: x.Status, CreatedAt: x.CreatedAt, UpdatedAt: x.UpdatedAt,
		})
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListOrgAccounts200JSONResponse(out), nil
}

// ListAccountTemplates implements GET /orgs/{orgId}/account-templates.
func (s *Server) ListAccountTemplates(ctx context.Context, req apigen.ListAccountTemplatesRequestObject) (apigen.ListAccountTemplatesResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAccountTemplates404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListAccountTemplates403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ts, err := s.Inventory.ListTemplates(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := apigen.AccountTemplateList{Items: []apigen.AccountTemplate{}}
	for _, t := range ts {
		out.Items = append(out.Items, toAPITemplate(t))
	}
	return apigen.ListAccountTemplates200JSONResponse(out), nil
}

// CreateAccountTemplate implements POST /orgs/{orgId}/account-templates.
func (s *Server) CreateAccountTemplate(ctx context.Context, req apigen.CreateAccountTemplateRequestObject) (apigen.CreateAccountTemplateResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateAccountTemplate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	t, err := s.Inventory.CreateTemplate(ctx, req.OrgId, inventory.TemplateCreate{
		Name: deref(req.Body.Name), Username: req.Body.Username, CredentialType: string(req.Body.CredentialType),
		Privileged: req.Body.Privileged != nil && *req.Body.Privileged, Description: deref(req.Body.Description),
	})
	switch {
	case errors.Is(err, iam.ErrConflict):
		return apigen.CreateAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("TEMPLATE_NAME_TAKEN",
			"A reusable account already has this name")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateAccountTemplate400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Invalid name, username (no spaces), credential type or description.")}, nil
	case errors.Is(err, iam.ErrNotFound):
		return apigen.CreateAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateAccountTemplate201JSONResponse(toAPITemplate(t)), nil
}

// GetAccountTemplate implements GET /orgs/{orgId}/account-templates/{templateId}.
func (s *Server) GetAccountTemplate(ctx context.Context, req apigen.GetAccountTemplateRequestObject) (apigen.GetAccountTemplateResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsRead, false)
	nf := apigen.GetAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAccountTemplate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	t, err := s.Inventory.GetTemplate(ctx, req.OrgId, req.TemplateId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetAccountTemplate200JSONResponse(toAPITemplate(t)), nil
}

// UpdateAccountTemplate implements PATCH /orgs/{orgId}/account-templates/{templateId}.
func (s *Server) UpdateAccountTemplate(ctx context.Context, req apigen.UpdateAccountTemplateRequestObject) (apigen.UpdateAccountTemplateResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	nf := apigen.UpdateAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateAccountTemplate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := inventory.TemplateUpdate{Name: req.Body.Name, Privileged: req.Body.Privileged, Description: req.Body.Description}
	if req.Body.CredentialType != nil {
		v := string(*req.Body.CredentialType)
		up.CredentialType = &v
	}
	if req.Body.Status != nil {
		v := string(*req.Body.Status)
		up.Status = &v
	}
	t, err := s.Inventory.UpdateTemplate(ctx, req.OrgId, req.TemplateId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("TEMPLATE_NAME_TAKEN",
			"A reusable account already has this name")}, nil
	case errors.Is(err, inventory.ErrHasSecret):
		return apigen.UpdateAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ACCOUNT_HAS_SECRET",
			"Remove the secret before changing the credential type")}, nil
	case errors.Is(err, inventory.ErrTemplateInUse):
		return apigen.UpdateAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("TEMPLATE_IN_USE",
			"Accounts follow this reusable account; its credential type cannot change")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateAccountTemplate400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Invalid name, credential type, description or status.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateAccountTemplate200JSONResponse(toAPITemplate(t)), nil
}

// DeleteAccountTemplate implements DELETE /orgs/{orgId}/account-templates/{templateId}.
func (s *Server) DeleteAccountTemplate(ctx context.Context, req apigen.DeleteAccountTemplateRequestObject) (apigen.DeleteAccountTemplateResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	nf := apigen.DeleteAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	// The template goes with its secret.
	case !allowed || !c.may(authz.SecretsWrite, authz.InstallOrgsWrite):
		return apigen.DeleteAccountTemplate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteTemplate(ctx, s.Vault, req.OrgId, req.TemplateId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrTemplateInUse):
		return apigen.DeleteAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("TEMPLATE_IN_USE",
			"Accounts were made from this reusable account; disable it instead")}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "deleting a template failed on its secret", "template", req.TemplateId.String(), "error", err)
		return apigen.DeleteAccountTemplate503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAccountTemplate204Response{}, nil
}

// SetAccountTemplateSecret implements PUT /orgs/{orgId}/account-templates/{templateId}/secret.
func (s *Server) SetAccountTemplateSecret(ctx context.Context, req apigen.SetAccountTemplateSecretRequestObject) (apigen.SetAccountTemplateSecretResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.SetAccountTemplateSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetAccountTemplateSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Vault == nil:
		return apigen.SetAccountTemplateSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	if _, token := tokenUser(ctx); token {
		t, err := s.Inventory.GetTemplate(ctx, req.OrgId, req.TemplateId)
		if errors.Is(err, iam.ErrNotFound) {
			return nf, nil
		} else if err != nil {
			return nil, err
		}
		if tokenReplacesSecret(ctx, t.HasSecret) {
			return apigen.SetAccountTemplateSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(replaceSecretDetail)}, nil
		}
	}
	sec := inventory.Secret{Password: deref(req.Body.Password), PrivateKey: deref(req.Body.PrivateKey), Passphrase: deref(req.Body.Passphrase),
		Token: deref(req.Body.Token), CACertificate: deref(req.Body.CaCertificate)}
	_, err = s.Inventory.SetTemplateSecret(ctx, s.Vault, req.OrgId, req.TemplateId, sec)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetAccountTemplateSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A password template takes password; an ssh_key template takes private_key, a key that parses, and its passphrase when it is encrypted; a token template takes token, without spaces, and optionally ca_certificate, PEM certificates.")}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "storing a template secret failed", "template", req.TemplateId.String(), "error", err)
		return apigen.SetAccountTemplateSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetAccountTemplateSecret204Response{}, nil
}

// DeleteAccountTemplateSecret implements DELETE /orgs/{orgId}/account-templates/{templateId}/secret.
func (s *Server) DeleteAccountTemplateSecret(ctx context.Context, req apigen.DeleteAccountTemplateSecretRequestObject) (apigen.DeleteAccountTemplateSecretResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsWrite, true)
	nf := apigen.DeleteAccountTemplateSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteAccountTemplateSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case s.Vault == nil:
		return apigen.DeleteAccountTemplateSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	_, err = s.Inventory.DeleteTemplateSecret(ctx, s.Vault, req.OrgId, req.TemplateId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "removing a template secret failed", "template", req.TemplateId.String(), "error", err)
		return apigen.DeleteAccountTemplateSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAccountTemplateSecret204Response{}, nil
}

// ApplyAccountTemplate implements POST /orgs/{orgId}/account-templates/{templateId}/apply.
func (s *Server) ApplyAccountTemplate(ctx context.Context, req apigen.ApplyAccountTemplateRequestObject) (apigen.ApplyAccountTemplateResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	nf := apigen.ApplyAccountTemplate404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: templateNotFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ApplyAccountTemplate403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	var assets, nodes []apigen.UUID
	if req.Body.Assets != nil {
		assets = *req.Body.Assets
	}
	if req.Body.Nodes != nil {
		nodes = *req.Body.Nodes
	}
	res, err := s.Inventory.ApplyTemplate(ctx, req.OrgId, req.TemplateId, assets, nodes)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrTemplateDisabled):
		return apigen.ApplyAccountTemplate409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("TEMPLATE_DISABLED",
			"This reusable account is disabled")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ApplyAccountTemplate400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Name assets or nodes, at most 1000 assets in all.")}, nil
	case err != nil:
		return nil, err
	}
	out := apigen.AccountTemplateApplyResult{Items: make([]struct {
		AccountId apigen.UUID                                   `json:"account_id"`
		AssetId   apigen.UUID                                   `json:"asset_id"`
		Outcome   apigen.AccountTemplateApplyResultItemsOutcome `json:"outcome"`
	}, 0, len(res))}
	for _, r := range res {
		out.Items = append(out.Items, struct {
			AccountId apigen.UUID                                   `json:"account_id"`
			AssetId   apigen.UUID                                   `json:"asset_id"`
			Outcome   apigen.AccountTemplateApplyResultItemsOutcome `json:"outcome"`
		}{AccountId: r.AccountID, AssetId: r.AssetID, Outcome: apigen.AccountTemplateApplyResultItemsOutcome(r.Outcome)})
	}
	return apigen.ApplyAccountTemplate200JSONResponse(out), nil
}
