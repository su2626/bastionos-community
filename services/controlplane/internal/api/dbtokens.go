// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

func (s *Server) toAPIDatabaseToken(user string, t connect.DatabaseToken) apigen.DatabaseToken {
	out := apigen.DatabaseToken{Id: t.ID, AccountId: t.Account, AssetName: t.AssetName, AccountUsername: t.Username,
		Protocol: t.Protocol, Port: t.Port, UserName: connect.ClientUser(user, t.Username, t.AssetName),
		CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, LastUsedAt: t.LastUsedAt}
	if t.Token != "" {
		token := t.Token
		out.Token = &token
	}
	out.Gateway.Port = s.DBPublicPort
	if out.Gateway.Port == 0 {
		out.Gateway.Port = 15432
	}
	switch t.Protocol {
	case connect.ProtocolMySQL:
		out.Gateway.Port = s.DBPublicMySQLPort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 13306
		}
	case connect.ProtocolRedis:
		out.Gateway.Port = s.DBPublicRedisPort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 16379
		}
	case connect.ProtocolMongoDB:
		out.Gateway.Port = s.DBPublicMongoDBPort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 17017
		}
	case connect.ProtocolSQLServer:
		out.Gateway.Port = s.DBPublicSQLServerPort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 11433
		}
	case connect.ProtocolOracle:
		out.Gateway.Port = s.DBPublicOraclePort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 12484
		}
		if t.OracleRoute != "" {
			out.Oracle = &struct {
				DatabaseService string `json:"database_service"`
				ServiceName     string `json:"service_name"`
			}{DatabaseService: t.OracleService, ServiceName: t.OracleRoute}
		}
	case connect.ProtocolKubernetes:
		out.Gateway.Port = s.DBPublicKubernetesPort
		if out.Gateway.Port == 0 {
			out.Gateway.Port = 16443
		}
		if s.DBPublicCA != "" {
			ca := s.DBPublicCA
			out.Gateway.CaCertificate = &ca
		}
	}
	if s.DBPublicHost != "" {
		host := s.DBPublicHost
		out.Gateway.Host = &host
	}
	return out
}

// CreateDatabaseToken implements POST /orgs/{orgId}/database-tokens.
func (s *Server) CreateDatabaseToken(ctx context.Context, req apigen.CreateDatabaseTokenRequestObject) (apigen.CreateDatabaseTokenResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("database token without principal")
	}
	if req.Body == nil {
		return apigen.CreateDatabaseToken400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	var ttl time.Duration
	if req.Body.TtlMinutes != nil {
		ttl = time.Duration(*req.Body.TtlMinutes) * time.Minute
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	var service string
	if req.Body.OracleService != nil {
		service = *req.Body.OracleService
	}
	t, err := s.Connections.IssueDatabaseToken(ctx, p.User, p.Session.ID, req.OrgId, req.Body.Account, req.Body.Asset, service, ttl, client)
	var denied *connect.DeniedError
	var waiting *connect.ConfirmationError
	switch {
	case errors.As(err, &waiting):
		return apigen.CreateDatabaseToken409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: confirmationRequired(waiting)}, nil
	case errors.Is(err, connect.ErrTargetNotFound):
		return apigen.CreateDatabaseToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, connect.ErrNotDatabase):
		return apigen.CreateDatabaseToken409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NOT_A_DATABASE", "The asset offers no database protocol")}, nil
	case errors.Is(err, connect.ErrOracleService):
		return apigen.CreateDatabaseToken400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("An Oracle token needs the service name of the database (oracle_service), for example FREEPDB1.")}, nil
	case errors.Is(err, connect.ErrTokenValidity):
		return apigen.CreateDatabaseToken400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("The validity must be 60 to 1440 minutes.")}, nil
	case errors.As(err, &denied) && denied.Reason == panicmode.ReasonAssetFrozen:
		return apigen.CreateDatabaseToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ASSET_FROZEN", "Asset frozen", assetFrozenDetail))}, nil
	case errors.As(err, &denied) && denied.Reason == connect.ReasonMaskedWorkbenchOnly:
		return apigen.CreateDatabaseToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "MASKED_WORKBENCH_ONLY", "Masked account",
				"Masking policies apply to this account: open it in the SQL workbench of the console, which masks the results."))}, nil
	case errors.As(err, &denied):
		return apigen.CreateDatabaseToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ACCESS_DENIED", "Access denied", "No access policy allows a connection to this account now."))}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateDatabaseToken201JSONResponse{
		Body:    s.toAPIDatabaseToken(p.User.Username, t),
		Headers: apigen.CreateDatabaseToken201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// ListDatabaseTokens implements GET /orgs/{orgId}/database-tokens.
func (s *Server) ListDatabaseTokens(ctx context.Context, req apigen.ListDatabaseTokensRequestObject) (apigen.ListDatabaseTokensResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("database tokens without principal")
	}
	ts, err := s.Connections.ListDatabaseTokens(ctx, p.User.ID, req.OrgId)
	if errors.Is(err, connect.ErrTargetNotFound) {
		return apigen.ListDatabaseTokens404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.DatabaseTokenList{Items: make([]apigen.DatabaseToken, 0, len(ts))}
	for _, t := range ts {
		out.Items = append(out.Items, s.toAPIDatabaseToken(p.User.Username, t))
	}
	return apigen.ListDatabaseTokens200JSONResponse(out), nil
}

// RevokeDatabaseToken implements DELETE /orgs/{orgId}/database-tokens/{tokenId}.
func (s *Server) RevokeDatabaseToken(ctx context.Context, req apigen.RevokeDatabaseTokenRequestObject) (apigen.RevokeDatabaseTokenResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("database token without principal")
	}
	err := s.Connections.RevokeDatabaseToken(ctx, p.User, p.Session.ID, req.OrgId, req.TokenId)
	if errors.Is(err, connect.ErrTargetNotFound) {
		return apigen.RevokeDatabaseToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RevokeDatabaseToken204Response{}, nil
}
