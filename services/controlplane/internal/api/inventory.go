// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// inventoryCaller returns the caller of an inventory operation and whether
// it sees the organization and holds perm there (or the installation
// permission matching write).
func (s *Server) inventoryCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.Inventory == nil {
		return c, false, false, errors.New("inventory not configured")
	}
	if c, err = s.caller(ctx, org); err != nil {
		return c, false, false, err
	}
	install := authz.InstallOrgsRead
	if write {
		install = authz.InstallOrgsWrite
	}
	return c, c.visible(), c.may(perm, install), nil
}

func idOrNil(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil
	}
	return *id
}

// isNilID tells the nil UUID given, "no node" as in a patch, from none given.
func isNilID(id *uuid.UUID) bool { return id != nil && *id == uuid.Nil }

func nilIfZero(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func idempotencyKey(k *string) string {
	if k == nil {
		return ""
	}
	return *k
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// Service accounts (ADR-0153).
var (
	errServiceAccountProblem = newProblem(http.StatusBadRequest, "SERVICE_ACCOUNT_INVALID", "Invalid service account",
		"A service account is privileged and signs in with an SSH certificate, or a password or an SSH key of its own.")
	errServiceAccountExistsProblem = newProblem(http.StatusConflict, "SERVICE_ACCOUNT_EXISTS", "Service account exists",
		"This asset already has an active service account.")
)

var errKeyReusedProblem = newProblem(http.StatusConflict, "IDEMPOTENCY_KEY_REUSED",
	"Idempotency key reused", "This key was used for a different request.")

// created runs a creating operation through the idempotency store and
// maps repository errors to recorded problem responses.
func (s *Server) created(ctx context.Context, org, user uuid.UUID, op string, key *string, body any,
	conflictCode, conflictTitle, invalid string, fn func(ctx context.Context, tx pgx.Tx) (any, string, error)) (idempotency.Response, error) {
	reqBody, _ := json.Marshal(body)
	resp, _, err := s.Idempotency.Do(ctx, org, user, op, idempotencyKey(key), reqBody, func(ctx context.Context, tx pgx.Tx) (idempotency.Response, error) {
		v, location, err := fn(ctx, tx)
		switch {
		case errors.Is(err, iam.ErrConflict):
			return problemResponse(newProblem(http.StatusConflict, conflictCode, conflictTitle, "")), nil
		case errors.Is(err, inventory.ErrJumpInvalid):
			return problemResponse(errJumpInvalidProblem), nil
		case errors.Is(err, inventory.ErrServiceAccount):
			return problemResponse(errServiceAccountProblem), nil
		case errors.Is(err, inventory.ErrServiceAccountExists):
			return problemResponse(errServiceAccountExistsProblem), nil
		case errors.Is(err, iam.ErrInvalid):
			return problemResponse(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", invalid)), nil
		case errors.Is(err, iam.ErrNotFound):
			return problemResponse(errNotFound), nil
		case err != nil:
			return idempotency.Response{}, err
		}
		b, err := json.Marshal(v)
		return idempotency.Response{Status: http.StatusCreated, Body: b, Location: location}, err
	})
	if errors.Is(err, idempotency.ErrKeyReused) {
		return problemResponse(errKeyReusedProblem), nil
	}
	return resp, err
}

func toAPIProtocols(ps []inventory.Protocol) []apigen.Protocol {
	out := make([]apigen.Protocol, 0, len(ps))
	for _, p := range ps {
		out = append(out, apigen.Protocol{Name: p.Name, Port: p.Port})
	}
	return out
}

func fromAPIProtocols(ps *[]apigen.Protocol) *[]inventory.Protocol {
	if ps == nil {
		return nil
	}
	out := make([]inventory.Protocol, 0, len(*ps))
	for _, p := range *ps {
		out = append(out, inventory.Protocol{Name: p.Name, Port: p.Port})
	}
	return &out
}

func toAPINode(n inventory.Node) apigen.Node {
	return apigen.Node{Id: n.ID, OrgId: n.OrgID, ParentId: nilIfZero(n.ParentID), Name: n.Name, CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt}
}

func toAPIAsset(a inventory.Asset) apigen.Asset {
	out := apigen.Asset{
		Id: a.ID, OrgId: a.OrgID, Name: a.Name, Address: a.Address, Platform: a.Platform, NodeId: nilIfZero(a.NodeID),
		Description: a.Description, Status: apigen.OrganizationStatus(a.Status), Protocols: toAPIProtocols(a.Protocols),
		ActiveAccounts: &a.ActiveAccounts, Tags: a.Tags, ZoneId: nilIfZero(a.ZoneID), CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if a.SSHHostKey != "" {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.SSHHostKey)); err == nil {
			fp := ssh.FingerprintSHA256(key)
			out.SshHostKeyFingerprint = &fp
		}
	}
	if a.RDPCertificate != "" {
		fp := "SHA256:" + a.RDPCertificate
		out.RdpCertificateFingerprint = &fp
	}
	if a.RDPCertificateCheck != "" {
		check := apigen.AssetRdpCertificateCheck(a.RDPCertificateCheck)
		out.RdpCertificateCheck = &check
	}
	if a.RDPCertificateCA != "" {
		out.RdpCertificateCa = &a.RDPCertificateCA
	}
	if a.RDPCertificateName != "" {
		out.RdpCertificateName = &a.RDPCertificateName
	}
	if a.SQLServerCertificate != "" {
		fp := "SHA256:" + a.SQLServerCertificate
		out.SqlserverCertificateFingerprint = &fp
	}
	if a.WebCertificate != "" {
		fp := "SHA256:" + a.WebCertificate
		out.WebCertificateFingerprint = &fp
	}
	if w := a.Web; w != nil {
		scheme, mode := apigen.WebSettingsScheme(w.Scheme), apigen.WebSettingsLoginMode(w.LoginMode)
		out.Web = &apigen.WebSettings{Scheme: &scheme, Path: &w.Path, LoginMode: &mode,
			UsernameSelector: emptyNil(w.UsernameSelector), PasswordSelector: emptyNil(w.PasswordSelector), SubmitSelector: emptyNil(w.SubmitSelector)}
	}
	return out
}

func emptyNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// fromAPIWeb reads the web settings of a request (ADR-0125).
func fromAPIWeb(w *apigen.WebSettings) *inventory.WebSettings {
	if w == nil {
		return nil
	}
	out := inventory.WebSettings{Path: deref(w.Path), UsernameSelector: deref(w.UsernameSelector),
		PasswordSelector: deref(w.PasswordSelector), SubmitSelector: deref(w.SubmitSelector)}
	if w.Scheme != nil {
		out.Scheme = string(*w.Scheme)
	}
	if w.LoginMode != nil {
		out.LoginMode = string(*w.LoginMode)
	}
	return &out
}

func toAPIAccount(a inventory.Account) apigen.Account {
	return apigen.Account{
		Id: a.ID, OrgId: a.OrgID, AssetId: a.AssetID, Username: a.Username, CredentialType: apigen.CredentialType(a.CredentialType),
		Privileged: a.Privileged, ServiceAccount: a.ServiceAccount, Description: a.Description, HasSecret: a.HasSecret, SecretUpdatedAt: a.SecretUpdatedAt,
		TemplateId: nilIfZero(a.TemplateID), SecretFromTemplate: a.SecretFromTemplate,
		Status:    apigen.OrganizationStatus(a.Status),
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}
}

// ListPlatforms implements GET /platforms.
func (s *Server) ListPlatforms(context.Context, apigen.ListPlatformsRequestObject) (apigen.ListPlatformsResponseObject, error) {
	out := apigen.PlatformList{Items: []apigen.Platform{}}
	for _, p := range inventory.Platforms() {
		defaults := []string{}
		for _, d := range p.Protocols[:p.Defaults] {
			defaults = append(defaults, d.Name)
		}
		out.Items = append(out.Items, apigen.Platform{
			Id: p.ID, DisplayName: p.DisplayName, Category: apigen.PlatformCategory(p.Category),
			Protocols: toAPIProtocols(p.Protocols), DefaultProtocols: defaults,
		})
	}
	return apigen.ListPlatforms200JSONResponse(out), nil
}

// --- Nodes ---

type rawCreateNode struct{ idempotency.Response }

func (r rawCreateNode) VisitCreateNodeResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// ListNodes implements GET /orgs/{orgId}/nodes.
func (s *Server) ListNodes(ctx context.Context, req apigen.ListNodesRequestObject) (apigen.ListNodesResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListNodes404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListNodes403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListNodes400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	nodes, next, err := s.Inventory.ListNodes(ctx, req.OrgId, p)
	if err != nil {
		return nil, err
	}
	out := apigen.NodePage{Items: []apigen.Node{}}
	for _, n := range nodes {
		item := toAPINode(n)
		item.Assets = &n.Assets
		out.Items = append(out.Items, item)
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListNodes200JSONResponse(out), nil
}

// CreateNode implements POST /orgs/{orgId}/nodes.
func (s *Server) CreateNode(ctx context.Context, req apigen.CreateNodeRequestObject) (apigen.CreateNodeResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateNode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateNode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createNode", req.Params.IdempotencyKey, req.Body,
		"NODE_NAME_TAKEN", "Another node with this name has the same parent", "Invalid node name.",
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			n, err := inventory.CreateNodeTx(ctx, tx, req.OrgId, idOrNil(req.Body.ParentId), req.Body.Name)
			return toAPINode(n), BasePath + "/orgs/" + req.OrgId.String() + "/nodes/" + n.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateNode{resp}, nil
}

// GetNode implements GET /orgs/{orgId}/nodes/{nodeId}.
func (s *Server) GetNode(ctx context.Context, req apigen.GetNodeRequestObject) (apigen.GetNodeResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetNode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetNode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	n, err := s.Inventory.GetNode(ctx, req.OrgId, req.NodeId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetNode200JSONResponse(toAPINode(n)), nil
}

// UpdateNode implements PATCH /orgs/{orgId}/nodes/{nodeId}.
func (s *Server) UpdateNode(ctx context.Context, req apigen.UpdateNodeRequestObject) (apigen.UpdateNodeResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.UpdateNode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateNode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	n, err := s.Inventory.UpdateNode(ctx, req.OrgId, req.NodeId, inventory.NodeUpdate{Name: req.Body.Name, Parent: req.Body.ParentId})
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateNode409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NODE_NAME_TAKEN", "Another node with this name has the same parent")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateNode400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name, or a parent below the node itself.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateNode200JSONResponse(toAPINode(n)), nil
}

// DeleteNode implements DELETE /orgs/{orgId}/nodes/{nodeId}.
func (s *Server) DeleteNode(ctx context.Context, req apigen.DeleteNodeRequestObject) (apigen.DeleteNodeResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	nf := apigen.DeleteNode404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteNode403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteNode(ctx, req.OrgId, req.NodeId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrNotEmpty):
		return apigen.DeleteNode409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NODE_NOT_EMPTY", "The node still has child nodes or assets, or a policy names it")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteNode204Response{}, nil
}

// --- Assets ---

type rawCreateAsset struct{ idempotency.Response }

func (r rawCreateAsset) VisitCreateAssetResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// ListAssets implements GET /orgs/{orgId}/assets.
func (s *Server) ListAssets(ctx context.Context, req apigen.ListAssetsRequestObject) (apigen.ListAssetsResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAssets404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListAssets403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListAssets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	f := inventory.AssetFilter{Node: idOrNil(req.Params.NodeId), Unfiled: isNilID(req.Params.NodeId), Status: statusFilter(req.Params.Status),
		Platform: deref(req.Params.Platform), Search: deref(req.Params.Q), Tags: deref(req.Params.Tag), Zone: idOrNil(req.Params.ZoneId)}
	assets, next, err := s.Inventory.ListAssets(ctx, req.OrgId, f, p)
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListAssets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid filter.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.AssetPage{Items: []apigen.Asset{}}
	for _, a := range assets {
		out.Items = append(out.Items, toAPIAsset(a))
	}
	if err := s.markPendingDeletions(ctx, req.OrgId, c.user.ID, out.Items); err != nil {
		return nil, err
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListAssets200JSONResponse(out), nil
}

// invalidAssetDetail is the detail of an asset refused as invalid. It
// names the addresses that are never targets (ADR-0119).
const invalidAssetDetail = "Invalid name, address, platform, protocols, tags or web settings (for an asset offering the protocol web only). An address must be an IP address or a host name; " +
	"loopback (127.0.0.0/8, ::1, localhost), unspecified (0.0.0.0, ::), link-local (169.254.0.0/16, fe80::/10) and multicast addresses are refused."

// CreateAsset implements POST /orgs/{orgId}/assets.
func (s *Server) CreateAsset(ctx context.Context, req apigen.CreateAssetRequestObject) (apigen.CreateAssetResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateAsset404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if p, err := s.assetClosed(ctx, &req.Body.Platform, req.Body.Protocols); err != nil {
		return nil, err
	} else if p != nil {
		return apigen.CreateAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createAsset", req.Params.IdempotencyKey, req.Body,
		"ASSET_NAME_TAKEN", "Asset name already in use", invalidAssetDetail,
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			create := inventory.AssetCreate{Name: req.Body.Name, Address: req.Body.Address, Platform: req.Body.Platform,
				NodeID: idOrNil(req.Body.NodeId), ZoneID: idOrNil(req.Body.ZoneId), Description: deref(req.Body.Description), Tags: deref(req.Body.Tags),
				Web: fromAPIWeb(req.Body.Web)}
			if ps := fromAPIProtocols(req.Body.Protocols); ps != nil {
				create.Protocols = *ps
			}
			// Asked only when an asset is really added: a replay of a
			// committed creation returns its response (ADR-0098). In this
			// transaction, so the count and the INSERT are one step.
			if err := s.Inventory.AdmitTx(ctx, tx); err != nil {
				return nil, "", err
			}
			a, err := inventory.CreateAssetTx(ctx, tx, req.OrgId, create)
			return toAPIAsset(a), BasePath + "/orgs/" + req.OrgId.String() + "/assets/" + a.ID.String(), err
		})
	if errors.Is(err, inventory.ErrAssetLimit) {
		return apigen.CreateAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ASSET_LIMIT_REACHED", "Asset limit reached",
				"The assets of the bastion exceed the edition's cap since more than 7 days, or reached the ceiling allowed during that grace (a fifth over the cap): adding assets is refused. Existing assets keep working."))}, nil
	}
	if err != nil {
		return nil, err
	}
	return rawCreateAsset{resp}, nil
}

// GetAsset implements GET /orgs/{orgId}/assets/{assetId}.
func (s *Server) GetAsset(ctx context.Context, req apigen.GetAssetRequestObject) (apigen.GetAssetResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	nf := apigen.GetAsset404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	a, err := s.Inventory.GetAsset(ctx, req.OrgId, req.AssetId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := []apigen.Asset{toAPIAsset(a)}
	if err := s.markPendingDeletions(ctx, req.OrgId, c.user.ID, out); err != nil {
		return nil, err
	}
	return apigen.GetAsset200JSONResponse(out[0]), nil
}

// UpdateAsset implements PATCH /orgs/{orgId}/assets/{assetId}.
func (s *Server) UpdateAsset(ctx context.Context, req apigen.UpdateAssetRequestObject) (apigen.UpdateAssetResponseObject, error) {
	c, visible, writes, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	// The status has its own right (ADR-0165); the rest needs assets:write.
	allowed := true
	if err == nil {
		rest := *req.Body
		rest.Status = nil
		if req.Body.Status != nil {
			allowed = c.may(authz.AssetsDisable, authz.InstallOrgsWrite)
		}
		if req.Body.Status == nil || rest != (apigen.AssetUpdate{}) {
			allowed = allowed && writes
		}
	}
	nf := apigen.UpdateAsset404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if p, err := s.assetClosed(ctx, req.Body.Platform, req.Body.Protocols); err != nil {
		return nil, err
	} else if p != nil {
		return apigen.UpdateAsset403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	up := inventory.AssetUpdate{Name: req.Body.Name, Address: req.Body.Address, Platform: req.Body.Platform,
		Node: req.Body.NodeId, Description: req.Body.Description, Protocols: fromAPIProtocols(req.Body.Protocols), Tags: req.Body.Tags, Zone: req.Body.ZoneId,
		ForgetSSHHostKey:           req.Body.ForgetSshHostKey != nil && *req.Body.ForgetSshHostKey,
		ForgetRDPCertificate:       req.Body.ForgetRdpCertificate != nil && *req.Body.ForgetRdpCertificate,
		ForgetSQLServerCertificate: req.Body.ForgetSqlserverCertificate != nil && *req.Body.ForgetSqlserverCertificate,
		Web:                        fromAPIWeb(req.Body.Web),
		ForgetWebCertificate:       req.Body.ForgetWebCertificate != nil && *req.Body.ForgetWebCertificate,
		RDPCertificatePin:          req.Body.RdpCertificatePin, RDPCertificateCA: req.Body.RdpCertificateCa,
		RDPCertificateName: req.Body.RdpCertificateName}
	if check := req.Body.RdpCertificateCheck; check != nil {
		v := string(*check)
		up.RDPCertificateCheck = &v
	}
	if req.Body.Status != nil {
		st := string(*req.Body.Status)
		up.Status = &st
	}
	a, err := s.Inventory.UpdateAsset(ctx, req.OrgId, req.AssetId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateAsset409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ASSET_NAME_TAKEN", "Asset name already in use")}, nil
	case errors.Is(err, inventory.ErrJumpInvalid):
		return apigen.UpdateAsset400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: jumpInvalid()}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateAsset400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidAssetDetail)}, nil
	case err != nil:
		return nil, err
	}
	out := []apigen.Asset{toAPIAsset(a)}
	if err := s.markPendingDeletions(ctx, req.OrgId, c.user.ID, out); err != nil {
		return nil, err
	}
	return apigen.UpdateAsset200JSONResponse(out[0]), nil
}

// ListAssetTags implements GET /orgs/{orgId}/asset-tags.
func (s *Server) ListAssetTags(ctx context.Context, req apigen.ListAssetTagsRequestObject) (apigen.ListAssetTagsResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAssetTags404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListAssetTags403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	tags, err := s.Inventory.ListTags(ctx, req.OrgId, deref(req.Params.Prefix))
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListAssetTags400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid prefix.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.AssetTagList{Items: []apigen.AssetTagCount{}}
	for _, t := range tags {
		out.Items = append(out.Items, apigen.AssetTagCount{Tag: t.Tag, Assets: t.Assets})
	}
	return apigen.ListAssetTags200JSONResponse(out), nil
}

// --- Accounts ---

type rawCreateAccount struct{ idempotency.Response }

func (r rawCreateAccount) VisitCreateAccountResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// ListAccounts implements GET /orgs/{orgId}/assets/{assetId}/accounts.
func (s *Server) ListAccounts(ctx context.Context, req apigen.ListAccountsRequestObject) (apigen.ListAccountsResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsRead, false)
	nf := apigen.ListAccounts404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListAccounts403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListAccounts400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	accounts, next, err := s.Inventory.ListAccounts(ctx, req.OrgId, req.AssetId, p)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.AccountPage{Items: []apigen.Account{}}
	for _, a := range accounts {
		out.Items = append(out.Items, toAPIAccount(a))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListAccounts200JSONResponse(out), nil
}

// CreateAccount implements POST /orgs/{orgId}/assets/{assetId}/accounts.
func (s *Server) CreateAccount(ctx context.Context, req apigen.CreateAccountRequestObject) (apigen.CreateAccountResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateAccount404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateAccount403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	// The asset is part of the operation: the same key and body on another
	// asset is a different request.
	body := struct {
		Asset uuid.UUID `json:"asset_id"`
		*apigen.AccountCreate
	}{req.AssetId, req.Body}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createAccount", req.Params.IdempotencyKey, body,
		"ACCOUNT_TAKEN", "This asset already has an account with this username", "Invalid username, credential type or description.",
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			a, err := inventory.CreateAccountTx(ctx, tx, req.OrgId, req.AssetId, inventory.AccountCreate{
				Username: req.Body.Username, CredentialType: string(req.Body.CredentialType),
				Privileged: deref(req.Body.Privileged), ServiceAccount: deref(req.Body.ServiceAccount), Description: deref(req.Body.Description)})
			return toAPIAccount(a), BasePath + "/orgs/" + req.OrgId.String() + "/accounts/" + a.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateAccount{resp}, nil
}

// GetAccount implements GET /orgs/{orgId}/accounts/{accountId}.
func (s *Server) GetAccount(ctx context.Context, req apigen.GetAccountRequestObject) (apigen.GetAccountResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsRead, false)
	nf := apigen.GetAccount404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAccount403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	a, err := s.Inventory.GetAccount(ctx, req.OrgId, req.AccountId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetAccount200JSONResponse(toAPIAccount(a)), nil
}

// UpdateAccount implements PATCH /orgs/{orgId}/accounts/{accountId}.
func (s *Server) UpdateAccount(ctx context.Context, req apigen.UpdateAccountRequestObject) (apigen.UpdateAccountResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	nf := apigen.UpdateAccount404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateAccount403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := inventory.AccountUpdate{Privileged: req.Body.Privileged, ServiceAccount: req.Body.ServiceAccount, Description: req.Body.Description}
	if req.Body.CredentialType != nil {
		v := string(*req.Body.CredentialType)
		up.CredentialType = &v
	}
	if req.Body.Status != nil {
		v := string(*req.Body.Status)
		up.Status = &v
	}
	a, err := s.Inventory.UpdateAccount(ctx, req.OrgId, req.AccountId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrHasSecret):
		return apigen.UpdateAccount409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ACCOUNT_HAS_SECRET",
			"Remove the secret before changing the credential type")}, nil
	case errors.Is(err, inventory.ErrRotationOpen):
		return apigen.UpdateAccount409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: rotationInProgress()}, nil
	case errors.Is(err, inventory.ErrServiceAccountExists):
		return apigen.UpdateAccount409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("SERVICE_ACCOUNT_EXISTS",
			"This asset already has an active service account")}, nil
	case errors.Is(err, inventory.ErrServiceAccount):
		return apigen.UpdateAccount400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A service account is privileged and signs in with an SSH certificate, or a password or an SSH key of its own.")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateAccount400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid credential type, description or status.")}, nil
	case err != nil:
		return nil, err
	}
	// Made a service account, or one again: its secret rotates (ADR-0153),
	// asked by a member who may change secrets.
	if a.ServiceAccount && a.HasSecret && (req.Body.ServiceAccount != nil || req.Body.Status != nil) && c.may(authz.SecretsWrite, authz.InstallOrgsWrite) {
		s.rotateServiceAccount(ctx, req.OrgId, a.ID, c.user)
	}
	return apigen.UpdateAccount200JSONResponse(toAPIAccount(a)), nil
}

// GetAssetDeletion implements GET /orgs/{orgId}/assets/{assetId}/deletion.
func (s *Server) GetAssetDeletion(ctx context.Context, req apigen.GetAssetDeletionRequestObject) (apigen.GetAssetDeletionResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsDelete, true)
	nf := apigen.GetAssetDeletion404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAssetDeletion403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	d, err := s.Inventory.AssetDeletion(ctx, req.OrgId, req.AssetId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case err != nil:
		return nil, err
	}
	return apigen.GetAssetDeletion200JSONResponse{
		Sessions: d.Sessions, OpenSessions: d.OpenSessions, LastSessionAt: d.LastSession,
		Recordings: d.Recordings, RecordingBytes: d.RecordingBytes, Commands: d.Commands, FileTransfers: d.Transfers,
		RulesChanged: d.PoliciesChanged, RulesDeleted: d.PoliciesDeleted, JumpZones: d.Zones,
		MayEraseHistory: c.inOrg.Has(authz.HistoryErase),
	}, nil
}

// DeleteAccount implements DELETE /orgs/{orgId}/accounts/{accountId}.
func (s *Server) DeleteAccount(ctx context.Context, req apigen.DeleteAccountRequestObject) (apigen.DeleteAccountResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AccountsWrite, true)
	nf := apigen.DeleteAccount404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	// The account goes with its secret.
	case !allowed || !c.may(authz.SecretsWrite, authz.InstallOrgsWrite):
		return apigen.DeleteAccount403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Inventory.DeleteAccount(ctx, s.Vault, req.OrgId, req.AccountId); {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, inventory.ErrInUse):
		return apigen.DeleteAccount409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ACCOUNT_IN_USE",
			"A connection or a policy refers to this account; disable it instead")}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "deleting an account failed on its secret", "account", req.AccountId.String(), "error", err)
		return apigen.DeleteAccount503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteAccount204Response{}, nil
}
