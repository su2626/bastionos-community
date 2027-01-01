// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// connectionsCaller is accessCaller for the connection history and
// termination (EP-SSH-05).
func (s *Server) connectionsCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.Connections == nil {
		return c, false, false, errors.New("connections not configured")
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

// oversight returns whose sessions the caller may see in org (ADR-0069):
// everyone with an installation-wide permission, otherwise what their
// roles and supervision links give.
func (s *Server) oversight(ctx context.Context, org uuid.UUID, c caller) (authz.Scope, error) {
	if c.installer.Has(authz.InstallOrgsRead) || c.installer.Has(authz.InstallAuditRead) {
		return authz.Everyone, nil
	}
	return s.Authz.Oversight(ctx, org, c.user.ID)
}

// oversees reports whether connection id of org is in the caller's scope.
// An unknown connection is not: both answer 404, so that a supervisor
// cannot tell the sessions outside their scope from those that do not
// exist.
func (s *Server) oversees(ctx context.Context, org uuid.UUID, c caller, id uuid.UUID) (bool, error) {
	scope, err := s.oversight(ctx, org, c)
	if err != nil || scope.All {
		return scope.All, err
	}
	owner, err := s.Connections.Owner(ctx, org, id)
	if errors.Is(err, connect.ErrNotFound) {
		return false, nil
	}
	return err == nil && scope.Covers(owner), err
}

func toAPIConnection(c connect.Connection) apigen.Connection {
	out := apigen.Connection{
		Id: c.ID, OrgId: c.Org, UserId: c.User, Username: c.Username, AssetId: c.Asset, AssetName: c.AssetName,
		AccountId: c.Account, AccountUsername: c.AccountName, Protocol: c.Protocol, Gateway: c.Gateway,
		ClientAddress: c.ClientAddress, Status: apigen.ConnectionStatus(c.Status), Reason: c.Reason,
		Actions: policyActions(c.Actions), AuthorizedAt: c.AuthorizedAt, ExpiresAt: c.ExpiresAt, StartedAt: c.StartedAt, EndedAt: c.EndedAt,
		LastSeenAt: c.LastSeenAt,
	}
	if c.TerminateRequestedAt != nil && c.TerminatedBy != nil {
		out.Termination = &apigen.ConnectionTerminationRecord{RequestedAt: *c.TerminateRequestedAt,
			RequestedBy: *c.TerminatedBy, Reason: c.TerminateReason}
	}
	return out
}

// ListConnections implements GET /orgs/{orgId}/connections.
func (s *Server) ListConnections(ctx context.Context, req apigen.ListConnectionsRequestObject) (apigen.ListConnectionsResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListConnections404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListConnections403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	scope, err := s.oversight(ctx, req.OrgId, who)
	if err != nil {
		return nil, err
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListConnections400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	conns, next, err := s.Connections.List(ctx, req.OrgId, p, deref(req.Params.Open), scope.Within())
	if err != nil {
		return nil, err
	}
	out := apigen.ConnectionPage{Items: []apigen.Connection{}}
	for _, c := range conns {
		out.Items = append(out.Items, toAPIConnection(c))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListConnections200JSONResponse(out), nil
}

// GetConnectionActivity implements GET /orgs/{orgId}/connection-activity.
func (s *Server) GetConnectionActivity(ctx context.Context, req apigen.GetConnectionActivityRequestObject) (apigen.GetConnectionActivityResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.GetConnectionActivity404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.GetConnectionActivity403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	scope, err := s.oversight(ctx, req.OrgId, who)
	if err != nil {
		return nil, err
	}
	days := 7
	if req.Params.Days != nil {
		days = *req.Params.Days
	}
	if days < 1 || days > connect.MaxActivityDays {
		return apigen.GetConnectionActivity400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("days must be between 1 and 31.")}, nil
	}
	loc := time.UTC
	if tz := deref(req.Params.Tz); tz != "" && tz != "UTC" {
		// Only names from the time zone database: LoadLocation also reads
		// files, so a path is refused before it gets there.
		if len(tz) > 64 || strings.ContainsAny(tz, ".\\") || strings.HasPrefix(tz, "/") {
			return apigen.GetConnectionActivity400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown time zone.")}, nil
		}
		if loc, err = time.LoadLocation(tz); err != nil {
			return apigen.GetConnectionActivity400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown time zone.")}, nil
		}
	}
	a, err := s.Connections.Activity(ctx, req.OrgId, days, loc, time.Now(), scope.Within())
	if err != nil {
		return nil, err
	}
	out := apigen.ConnectionActivity{Users: a.Users, Open: a.Open}
	out.Days = make([]struct {
		Connections int                `json:"connections"`
		Day         openapi_types.Date `json:"day"`
		Failed      int                `json:"failed"`
	}, len(a.Days))
	for i, d := range a.Days {
		out.Days[i].Day = openapi_types.Date{Time: time.Date(d.Day.Year(), d.Day.Month(), d.Day.Day(), 0, 0, 0, 0, time.UTC)}
		out.Days[i].Connections, out.Days[i].Failed = d.Connections, d.Failed
	}
	out.TopAssets = make([]struct {
		AssetId     apigen.UUID `json:"asset_id"`
		AssetName   string      `json:"asset_name"`
		Connections int         `json:"connections"`
	}, len(a.Top))
	for i, t := range a.Top {
		out.TopAssets[i].AssetId, out.TopAssets[i].AssetName, out.TopAssets[i].Connections = t.Asset, t.AssetName, t.Connections
	}
	return apigen.GetConnectionActivity200JSONResponse(out), nil
}

// GetConnection implements GET /orgs/{orgId}/connections/{connectionId}.
func (s *Server) GetConnection(ctx context.Context, req apigen.GetConnectionRequestObject) (apigen.GetConnectionResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	nf := apigen.GetConnection404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetConnection403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	c, err := s.Connections.Get(ctx, req.OrgId, req.ConnectionId)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetConnection200JSONResponse(toAPIConnection(c)), nil
}

// TerminateConnection implements POST /orgs/{orgId}/connections/{connectionId}/terminate.
func (s *Server) TerminateConnection(ctx context.Context, req apigen.TerminateConnectionRequestObject) (apigen.TerminateConnectionResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsTerminate, true)
	nf := apigen.TerminateConnection404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.TerminateConnection403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	conn, err := s.Connections.Terminate(ctx, req.OrgId, req.ConnectionId, who.user, req.Body.Reason)
	switch {
	case errors.Is(err, connect.ErrInvalidReason):
		return apigen.TerminateConnection400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A reason of 1 to 500 characters, without control characters, is required.")}, nil
	case errors.Is(err, connect.ErrNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrState):
		return apigen.TerminateConnection409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"CONNECTION_ENDED", "The connection has already ended")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.TerminateConnection202JSONResponse(toAPIConnection(conn)), nil
}

// ListTransfers implements GET /orgs/{orgId}/connections/{connectionId}/transfers.
func (s *Server) ListTransfers(ctx context.Context, req apigen.ListTransfersRequestObject) (apigen.ListTransfersResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	nf := apigen.ListTransfers404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListTransfers403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListTransfers400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	ts, next, err := s.Connections.Transfers(ctx, req.OrgId, req.ConnectionId, p)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.TransferPage{Items: []apigen.Transfer{}}
	for _, t := range ts {
		item := apigen.Transfer{Id: t.ID, ConnectionId: t.Connection, Channel: t.Channel, Operation: apigen.TransferOperation(t.Operation),
			Path: t.Path, Bytes: t.Bytes, Outcome: apigen.TransferOutcome(t.Outcome), StartedAt: t.StartedAt, EndedAt: t.EndedAt}
		if t.TargetPath != "" {
			item.TargetPath = &t.TargetPath
		}
		if t.SHA256 != "" {
			item.Sha256 = &t.SHA256
		}
		out.Items = append(out.Items, item)
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListTransfers200JSONResponse(out), nil
}

// ListCommands implements GET /orgs/{orgId}/connections/{connectionId}/commands.
func (s *Server) ListCommands(ctx context.Context, req apigen.ListCommandsRequestObject) (apigen.ListCommandsResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	nf := apigen.ListCommands404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListCommands403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListCommands400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	cs, next, err := s.Connections.Commands(ctx, req.OrgId, req.ConnectionId, p)
	if errors.Is(err, connect.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.CommandPage{Items: []apigen.Command{}}
	for _, c := range cs {
		item := apigen.Command{Id: c.ID, ConnectionId: c.Connection, Channel: c.Channel,
			Source: apigen.CommandSource(c.Source), Command: c.Command, Redacted: c.Redacted, Truncated: c.Truncated,
			ExitStatus: c.ExitStatus, StartedAt: c.StartedAt, EndedAt: c.EndedAt}
		if len(c.TypedBy) > 0 {
			ids := append([]uuid.UUID(nil), c.TypedBy...)
			item.TypedBy = &ids
		}
		if p := c.Policy; p != nil {
			item.Policy = &apigen.CommandPolicyRef{Id: p.ID, Name: p.Name, Version: p.Version, Action: apigen.CommandPolicyAction(p.Action)}
		}
		item.ReviewId, item.ReviewStatus = reviewOf(c)
		item.Broadcast = c.Broadcast
		out.Items = append(out.Items, item)
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListCommands200JSONResponse(out), nil
}

// CreateTerminalTicket implements POST /orgs/{orgId}/terminal-tickets.
func (s *Server) CreateTerminalTicket(ctx context.Context, req apigen.CreateTerminalTicketRequestObject) (apigen.CreateTerminalTicketResponseObject, error) {
	if s.Connections == nil {
		return nil, errors.New("connections not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("terminal ticket without principal")
	}
	nf := apigen.CreateTerminalTicket404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if req.Body == nil {
		return apigen.CreateTerminalTicket400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A body is required.")}, nil
	}
	mode := apigen.TerminalModeSsh
	if req.Body.Mode != nil {
		mode = *req.Body.Mode
	}
	if !mode.Valid() {
		return apigen.CreateTerminalTicket400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("The mode must be ssh, sftp, rdp, vnc, sql or telnet.")}, nil
	}
	native := req.Body.Client != nil && *req.Body.Client == apigen.Native
	if req.Body.Client != nil && !req.Body.Client.Valid() {
		return apigen.CreateTerminalTicket400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("The client must be browser or native.")}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	issue := s.Connections.IssueTicket
	if native {
		issue = s.Connections.IssueNativeTicket
	}
	t, err := issue(ctx, p.User, p.Session.ID, req.OrgId, req.Body.Account, req.Body.Asset, string(mode), client)
	var denied *connect.DeniedError
	var waiting *connect.ConfirmationError
	switch {
	case errors.As(err, &waiting):
		return apigen.CreateTerminalTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: confirmationRequired(waiting)}, nil
	case errors.Is(err, connect.ErrNotDesktop):
		return apigen.CreateTerminalTicket400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A native client opens the modes rdp, vnc, ssh and sftp only.")}, nil
	case errors.Is(err, connect.ErrTargetNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrNotSQL):
		return apigen.CreateTerminalTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("NOT_SQL",
			"The asset offers no PostgreSQL, MySQL/MariaDB or SQL Server")}, nil
	case errors.As(err, &denied) && denied.Reason == panicmode.ReasonAssetFrozen:
		return apigen.CreateTerminalTicket403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ASSET_FROZEN", "Asset frozen", assetFrozenDetail))}, nil
	case errors.As(err, &denied):
		return apigen.CreateTerminalTicket403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(
			newProblem(http.StatusForbidden, "ACCESS_DENIED", "Access denied", "No access policy allows this on this account: a shell, a desktop or the SQL workbench needs connect, files need download or upload."))}, nil
	case err != nil:
		return nil, err
	}
	body := apigen.TerminalTicket{Ticket: t.Token, AccountId: t.Account, AssetName: t.AssetName, AccountUsername: t.Username,
		Mode: apigen.TerminalMode(t.Mode), ExpiresAt: t.ExpiresAt}
	if t.Protocol != "" {
		protocol := apigen.TerminalTicketProtocol(t.Protocol)
		body.Protocol = &protocol
	}
	if native {
		body.RdpGateway = &struct {
			Host *string `json:"host,omitempty"`
			Port int     `json:"port"`
		}{Port: s.RDPPublicPort}
		if s.SSHPublicHost != "" {
			host := s.SSHPublicHost
			body.RdpGateway.Host = &host
		}
	}
	return apigen.CreateTerminalTicket201JSONResponse{
		Body:    body,
		Headers: apigen.CreateTerminalTicket201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// ListMyTargets implements GET /orgs/{orgId}/my-targets.
func (s *Server) ListMyTargets(ctx context.Context, req apigen.ListMyTargetsRequestObject) (apigen.ListMyTargetsResponseObject, error) {
	if s.Access == nil || s.IAM == nil {
		return nil, errors.New("access policies not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("targets without principal")
	}
	// Members only, whatever their roles: it is their own access.
	orgs, err := s.IAM.UserOrganizations(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(tokenOrgs(ctx, orgs), req.OrgId) {
		return apigen.ListMyTargets404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	protocol := apigen.ListMyTargetsParamsProtocol("ssh")
	if req.Params.Protocol != nil {
		protocol = *req.Params.Protocol
	}
	if !protocol.Valid() {
		return apigen.ListMyTargets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("The protocol must be one the targets list names.")}, nil
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	t, err := s.Access.TargetsFor(ctx, req.OrgId, p.User.ID, client, time.Now(), string(protocol))
	if err != nil {
		return nil, err
	}
	out := apigen.MyTargets{Assets: make([]apigen.MyTargetAsset, 0, len(t.Assets)), Nodes: make([]apigen.MyTargetNode, 0, len(t.Nodes)), Truncated: t.Truncated}
	out.SshGateway.Port = s.SSHPublicPort
	if out.SshGateway.Port == 0 {
		out.SshGateway.Port = 22
	}
	if s.SSHPublicHost != "" {
		out.SshGateway.Host = &s.SSHPublicHost
	}
	for _, a := range t.Assets {
		accounts := make([]apigen.MyTargetAccount, 0, len(a.Accounts))
		for _, c := range a.Accounts {
			actions := make([]apigen.PolicyAction, 0, len(c.Actions))
			for _, x := range c.Actions {
				actions = append(actions, apigen.PolicyAction(x))
			}
			accounts = append(accounts, apigen.MyTargetAccount{Id: c.ID, Username: c.Username, CredentialType: apigen.CredentialType(c.CredentialType),
				Privileged: c.Privileged, Actions: actions, EndsAt: c.Ends})
		}
		out.Assets = append(out.Assets, apigen.MyTargetAsset{Id: a.ID, Name: a.Name, Address: a.Address, Platform: a.Platform,
			NodeId: nilIfZero(a.Node), SshPort: a.Port, Tags: a.Tags, Accounts: accounts, Protocols: &a.Protocols})
	}
	for _, n := range t.Nodes {
		out.Nodes = append(out.Nodes, apigen.MyTargetNode{Id: n.ID, ParentId: nilIfZero(n.Parent), Name: n.Name})
	}
	return apigen.ListMyTargets200JSONResponse(out), nil
}

// ListMyAccess implements GET /orgs/{orgId}/my-access.
func (s *Server) ListMyAccess(ctx context.Context, req apigen.ListMyAccessRequestObject) (apigen.ListMyAccessResponseObject, error) {
	if s.Access == nil || s.IAM == nil {
		return nil, errors.New("access policies not configured")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("access without principal")
	}
	// Members only, whatever their roles: it is their own access.
	orgs, err := s.IAM.UserOrganizations(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(tokenOrgs(ctx, orgs), req.OrgId) {
		return apigen.ListMyAccess404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	f := access.AccessFilter{Limit: 100}
	if req.Params.Q != nil {
		f.Q = *req.Params.Q
	}
	if req.Params.Platform != nil {
		f.Platforms = *req.Params.Platform
	}
	if req.Params.NodeId != nil {
		f.Node = *req.Params.NodeId
	}
	if req.Params.Offset != nil {
		f.Offset = *req.Params.Offset
	}
	if req.Params.Limit != nil {
		f.Limit = *req.Params.Limit
	}
	if len(f.Q) > 200 || len(f.Platforms) > 20 || f.Offset < 0 || f.Offset > 100000 || f.Limit < 1 || f.Limit > 500 {
		return apigen.ListMyAccess400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"q is at most 200 characters, platform at most 20, offset at most 100000 and limit from 1 to 500.")}, nil
	}
	if _, relayed := relayFrom(ctx); relayed {
		// Through an access relay only the web terminal opens (terminal
		// tickets): desktops, databases and tokens are not offered.
		f.Protocols = []string{"ssh", "telnet"}
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	a, err := s.Access.All(ctx, req.OrgId, p.User.ID, client, time.Now(), f)
	if err != nil {
		return nil, err
	}
	out := s.myAccess(a, false)
	if s.Inventory != nil {
		ids := make([]uuid.UUID, len(out.Items))
		for i, x := range out.Items {
			ids[i] = x.Id
		}
		pending, err := s.Inventory.PendingDeletions(ctx, req.OrgId, p.User.ID, ids)
		if err != nil {
			return nil, err
		}
		for i := range out.Items {
			if r, ok := pending[out.Items[i].Id]; ok {
				out.Items[i].PendingDeletion = toAPIPendingDeletion(r, p.User.ID)
			}
		}
	}
	return apigen.ListMyAccess200JSONResponse(out), nil
}

// myAccess shapes access for my-access and members/{userId}/access; rules
// names the rules behind each account (callers with policies:read only).
func (s *Server) myAccess(a access.Access, rules bool) apigen.MyAccess {
	out := apigen.MyAccess{Items: make([]apigen.MyAccessAsset, 0, len(a.Assets)), Nodes: make([]apigen.MyTargetNode, 0, len(a.Nodes)),
		Total: a.Total, Platforms: a.Platforms, Truncated: a.Truncated}
	out.SshGateway.Port = s.SSHPublicPort
	if out.SshGateway.Port == 0 {
		out.SshGateway.Port = 22
	}
	if s.SSHPublicHost != "" {
		out.SshGateway.Host = &s.SSHPublicHost
	}
	for _, x := range a.Assets {
		protocols := make([]apigen.MyAccessProtocol, 0, len(x.Access))
		for _, pr := range x.Access {
			accounts := make([]apigen.MyTargetAccount, 0, len(pr.Accounts))
			for _, c := range pr.Accounts {
				actions := make([]apigen.PolicyAction, 0, len(c.Actions))
				for _, act := range c.Actions {
					actions = append(actions, apigen.PolicyAction(act))
				}
				accounts = append(accounts, apigen.MyTargetAccount{Id: c.ID, Username: c.Username, CredentialType: apigen.CredentialType(c.CredentialType),
					Privileged: c.Privileged, Actions: actions, EndsAt: c.Ends})
				if rules {
					ids := c.Policies
					if ids == nil {
						ids = []uuid.UUID{}
					}
					accounts[len(accounts)-1].PolicyIds = &ids
				}
			}
			protocols = append(protocols, apigen.MyAccessProtocol{Protocol: pr.Protocol, Port: pr.Port, Accounts: accounts})
		}
		out.Items = append(out.Items, apigen.MyAccessAsset{Id: x.ID, Name: x.Name, Address: x.Address, Platform: x.Platform,
			NodeId: nilIfZero(x.Node), Tags: x.Tags, Access: protocols})
	}
	for _, n := range a.Nodes {
		out.Nodes = append(out.Nodes, apigen.MyTargetNode{Id: n.ID, ParentId: nilIfZero(n.Parent), Name: n.Name})
	}
	return out
}

// ListMemberAccess implements GET /orgs/{orgId}/members/{userId}/access.
func (s *Server) ListMemberAccess(ctx context.Context, req apigen.ListMemberAccessRequestObject) (apigen.ListMemberAccessResponseObject, error) {
	if s.Access == nil {
		return nil, errors.New("access policies not configured")
	}
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListMemberAccess404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListMemberAccess403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	f := access.AccessFilter{Limit: 100}
	if req.Params.Q != nil {
		f.Q = *req.Params.Q
	}
	if req.Params.Platform != nil {
		f.Platforms = *req.Params.Platform
	}
	if req.Params.Offset != nil {
		f.Offset = *req.Params.Offset
	}
	if req.Params.Limit != nil {
		f.Limit = *req.Params.Limit
	}
	var client netip.Addr
	if req.Params.SourceIp != nil {
		client, err = netip.ParseAddr(*req.Params.SourceIp)
		if err != nil {
			return apigen.ListMemberAccess400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid source_ip.")}, nil
		}
	}
	if len(f.Q) > 200 || len(f.Platforms) > 20 || f.Offset < 0 || f.Offset > 100000 || f.Limit < 1 || f.Limit > 500 {
		return apigen.ListMemberAccess400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"q is at most 200 characters, platform at most 20, offset at most 100000 and limit from 1 to 500.")}, nil
	}
	a, err := s.Access.All(ctx, req.OrgId, req.UserId, client, time.Now(), f)
	if err != nil {
		return nil, err
	}
	return apigen.ListMemberAccess200JSONResponse(s.myAccess(a, true)), nil
}

// CreateMonitorTicket implements POST /orgs/{orgId}/connections/{connectionId}/monitor-tickets.
func (s *Server) CreateMonitorTicket(ctx context.Context, req apigen.CreateMonitorTicketRequestObject) (apigen.CreateMonitorTicketResponseObject, error) {
	who, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsMonitor, true)
	nf := apigen.CreateMonitorTicket404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.CreateMonitorTicket403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if ok, err := s.oversees(ctx, req.OrgId, who, req.ConnectionId); err != nil {
		return nil, err
	} else if !ok {
		return nf, nil
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("monitor ticket without principal")
	}
	client, _ := netip.ParseAddr(clientFrom(ctx).Address)
	t, err := s.Connections.CreateMonitorTicket(ctx, req.OrgId, req.ConnectionId, who.user, p.Session.ID, req.Body.Reason, client)
	switch {
	case errors.Is(err, connect.ErrInvalidReason):
		return apigen.CreateMonitorTicket400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A reason of 1 to 500 characters, without control characters, is required.")}, nil
	case errors.Is(err, connect.ErrNotFound):
		return nf, nil
	case errors.Is(err, connect.ErrState):
		return apigen.CreateMonitorTicket409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"CONNECTION_ENDED", "Only an active SSH connection can be watched")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateMonitorTicket201JSONResponse{Body: apigen.MonitorTicket{Ticket: t.Token, MonitorId: t.ID, ExpiresAt: t.ExpiresAt},
		Headers: apigen.CreateMonitorTicket201ResponseHeaders{CacheControl: &noStore}}, nil
}

// assetFrozenDetail is told when panic mode froze the asset (ADR-0046).
const assetFrozenDetail = "This asset is frozen by panic mode: no new connection is allowed until an administrator lifts the freeze."
