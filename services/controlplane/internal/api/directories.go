// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/directory"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// LDAP and Active Directory synchronization (EP-IAM-04, EP-IAM-06,
// ADR-0029).

func toAPIDirectory(d directory.Directory) apigen.Directory {
	return apigen.Directory{
		Id: d.ID, OrgId: d.OrgID, Name: d.Name, Flavor: apigen.DirectoryFlavor(d.Flavor), Url: d.URL, FallbackUrls: d.FallbackURLs, StartTls: d.StartTLS,
		CaPem: d.CAPEM, BindDn: d.BindDN, HasBindSecret: d.HasBindSecret, UserBaseDn: d.UserBaseDN, UserFilter: d.UserFilter,
		GroupBaseDn: d.GroupBaseDN, GroupFilter: d.GroupFilter, IdAttribute: d.IDAttribute, UsernameAttribute: d.UsernameAttribute,
		DisplayNameAttribute: d.DisplayNameAttribute, EmailAttribute: d.EmailAttribute, GroupNameAttribute: d.GroupNameAttribute,
		MemberAttribute: d.MemberAttribute, CreateGroups: d.CreateGroups, SyncIntervalMinutes: d.SyncIntervalMinutes,
		Status: apigen.OrganizationStatus(d.Status), LastRunAt: d.LastRunAt, LastSuccessAt: d.LastSuccessAt, LastError: d.LastError,
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt, Synchronized: d.Synchronized, ActiveUsers: d.ActiveUsers,
	}
}

func toAPIRun(r directory.Run) apigen.DirectorySync {
	c := r.Counts
	out := apigen.DirectorySync{
		Id: r.ID, DirectoryId: r.DirectoryID, DryRun: r.DryRun, Trigger: apigen.DirectorySyncTrigger(r.Trigger),
		Status: apigen.DirectorySyncStatus(r.Status), StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Error: r.Error,
		Counts: apigen.DirectoryCounts{
			UsersSeen: c.UsersSeen, GroupsSeen: c.GroupsSeen, Created: c.Created, Updated: c.Updated, Disabled: c.Disabled,
			Enabled: c.Enabled, GroupsCreated: c.GroupsCreated, GroupsLinked: c.GroupsLinked, MembersAdded: c.MembersAdded,
			MembersRemoved: c.MembersRemoved, Conflicts: c.Conflicts,
		},
		Conflicts: []apigen.DirectoryConflict{},
	}
	for _, x := range r.Conflicts {
		out.Conflicts = append(out.Conflicts, apigen.DirectoryConflict{Code: x.Code, Subject: x.Subject})
	}
	return out
}

func toAPIDirectoryGroup(g directory.Group) apigen.DirectoryGroup {
	out := apigen.DirectoryGroup{Id: g.ID, Dn: g.DN, Name: g.Name, GroupId: g.GroupID, Present: g.Present, Members: g.Members}
	if g.GroupName != "" {
		out.GroupName = &g.GroupName
	}
	return out
}

// directoriesCaller checks directories:read or :write, or the installation
// permission on organizations.
func (s *Server) directoriesCaller(ctx context.Context, org uuid.UUID, write bool) (visible, allowed bool, err error) {
	if s.Directories == nil {
		return false, false, errors.New("directories not configured")
	}
	c, err := s.caller(ctx, org)
	if err != nil {
		return false, false, err
	}
	perm, install := authz.DirectoriesRead, authz.InstallOrgsRead
	if write {
		perm, install = authz.DirectoriesWrite, authz.InstallOrgsWrite
	}
	return c.visible(), c.may(perm, install), nil
}

const directoryInvalid = "Invalid directory: TLS is required (ldaps://, or ldap:// with start_tls, for the fallback servers too; at most 4, none repeated), DNs and LDAP filters must parse, " +
	"the bind account is a DN (or user@domain or DOMAIN\\user with Active Directory), " +
	"attribute names are LDAP names, the CA is PEM certificates, and the interval is 0 or 15 to 1440 minutes."

func directoryConfig(b apigen.DirectoryUpdate) directory.Config {
	c := directory.Config{
		Name: b.Name, URL: b.Url, FallbackURLs: b.FallbackUrls, StartTLS: b.StartTls, CAPEM: b.CaPem, BindDN: b.BindDn, UserBaseDN: b.UserBaseDn,
		UserFilter: b.UserFilter, GroupBaseDN: b.GroupBaseDn, GroupFilter: b.GroupFilter, IDAttribute: b.IdAttribute,
		UsernameAttribute: b.UsernameAttribute, DisplayNameAttribute: b.DisplayNameAttribute, EmailAttribute: b.EmailAttribute,
		GroupNameAttribute: b.GroupNameAttribute, MemberAttribute: b.MemberAttribute, CreateGroups: b.CreateGroups,
		SyncIntervalMinutes: b.SyncIntervalMinutes,
	}
	if b.Status != nil {
		st := string(*b.Status)
		c.Status = &st
	}
	return c
}

// ListDirectories implements GET /orgs/{orgId}/directories.
func (s *Server) ListDirectories(ctx context.Context, req apigen.ListDirectoriesRequestObject) (apigen.ListDirectoriesResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListDirectories404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListDirectories403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ds, err := s.Directories.List(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := apigen.DirectoryList{Items: []apigen.Directory{}}
	for _, d := range ds {
		out.Items = append(out.Items, toAPIDirectory(d))
	}
	return apigen.ListDirectories200JSONResponse(out), nil
}

// CreateDirectory implements POST /orgs/{orgId}/directories.
func (s *Server) CreateDirectory(ctx context.Context, req apigen.CreateDirectoryRequestObject) (apigen.CreateDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	c := directoryConfig(apigen.DirectoryUpdate{
		Name: &b.Name, Url: &b.Url, FallbackUrls: b.FallbackUrls, StartTls: b.StartTls, CaPem: b.CaPem, BindDn: &b.BindDn, UserBaseDn: &b.UserBaseDn,
		UserFilter: b.UserFilter, GroupBaseDn: b.GroupBaseDn, GroupFilter: b.GroupFilter, IdAttribute: b.IdAttribute,
		UsernameAttribute: b.UsernameAttribute, DisplayNameAttribute: b.DisplayNameAttribute, EmailAttribute: b.EmailAttribute,
		GroupNameAttribute: b.GroupNameAttribute, MemberAttribute: b.MemberAttribute, CreateGroups: b.CreateGroups,
		SyncIntervalMinutes: b.SyncIntervalMinutes,
	})
	d, err := s.Directories.Create(ctx, req.OrgId, string(b.Flavor), c)
	switch {
	case errors.Is(err, iam.ErrConflict):
		return apigen.CreateDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DIRECTORY_NAME_TAKEN",
			"A directory already has this name")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.CreateDirectory400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(directoryInvalid)}, nil
	case errors.Is(err, iam.ErrNotFound):
		return apigen.CreateDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateDirectory201JSONResponse(toAPIDirectory(d)), nil
}

// GetDirectory implements GET /orgs/{orgId}/directories/{directoryId}.
func (s *Server) GetDirectory(ctx context.Context, req apigen.GetDirectoryRequestObject) (apigen.GetDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, false)
	nf := apigen.GetDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	d, err := s.Directories.Get(ctx, req.OrgId, req.DirectoryId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetDirectory200JSONResponse(toAPIDirectory(d)), nil
}

// UpdateDirectory implements PATCH /orgs/{orgId}/directories/{directoryId}.
func (s *Server) UpdateDirectory(ctx context.Context, req apigen.UpdateDirectoryRequestObject) (apigen.UpdateDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.UpdateDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	d, err := s.Directories.Update(ctx, req.OrgId, req.DirectoryId, directoryConfig(*req.Body))
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DIRECTORY_NAME_TAKEN",
			"A directory already has this name")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateDirectory400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(directoryInvalid)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateDirectory200JSONResponse(toAPIDirectory(d)), nil
}

// DeleteDirectory implements DELETE /orgs/{orgId}/directories/{directoryId}.
func (s *Server) DeleteDirectory(ctx context.Context, req apigen.DeleteDirectoryRequestObject) (apigen.DeleteDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.DeleteDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	del, err := s.Directories.Delete(ctx, req.OrgId, req.DirectoryId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, directory.ErrBusy):
		return apigen.DeleteDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DIRECTORY_BUSY",
			"A run of this directory is under way")}, nil
	case errors.Is(err, directory.ErrLastAdmin):
		return apigen.DeleteDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("LAST_ADMIN",
			"The directory owns the last installation administrator: give another user that role first")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteDirectory200JSONResponse(apigen.DirectoryDeletion{Retired: del.Retired, UsersDisabled: del.UsersDisabled}), nil
}

// SetDirectoryBindSecret implements PUT /orgs/{orgId}/directories/{directoryId}/bind-secret.
func (s *Server) SetDirectoryBindSecret(ctx context.Context, req apigen.SetDirectoryBindSecretRequestObject) (apigen.SetDirectoryBindSecretResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.SetDirectoryBindSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetDirectoryBindSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.Directories.SetBindSecret(ctx, req.OrgId, req.DirectoryId, deref(req.Body.Password))
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetDirectoryBindSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"The password must be 1 to 1024 bytes of text.")}, nil
	case errors.Is(err, directory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "storing a directory bind password failed", "directory", req.DirectoryId.String(), "error", err)
		return apigen.SetDirectoryBindSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetDirectoryBindSecret204Response{}, nil
}

// TestDirectory implements POST /orgs/{orgId}/directories/{directoryId}/test.
func (s *Server) TestDirectory(ctx context.Context, req apigen.TestDirectoryRequestObject) (apigen.TestDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.TestDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.TestDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	c, err := s.Directories.Test(ctx, req.OrgId, req.DirectoryId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	}
	if err != nil {
		code, msg := directory.Describe(err)
		if code == "INTERNAL" {
			s.Log.WarnContext(ctx, "directory test failed", "directory", req.DirectoryId.String(), "error", err)
		}
		return apigen.TestDirectory200JSONResponse(apigen.DirectoryTest{Ok: false, Error: &code, Message: &msg}), nil
	}
	return apigen.TestDirectory200JSONResponse(apigen.DirectoryTest{Ok: true, Users: &c.UsersSeen, Groups: &c.GroupsSeen}), nil
}

// SyncDirectory implements POST /orgs/{orgId}/directories/{directoryId}/syncs.
func (s *Server) SyncDirectory(ctx context.Context, req apigen.SyncDirectoryRequestObject) (apigen.SyncDirectoryResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.SyncDirectory404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SyncDirectory403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	opt := directory.Options{Trigger: directory.TriggerManual}
	if req.Body != nil {
		opt.DryRun = req.Body.DryRun != nil && *req.Body.DryRun
		opt.Force = req.Body.Force != nil && *req.Body.Force
	}
	run, err := s.Directories.Sync(ctx, req.OrgId, req.DirectoryId, opt)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, directory.ErrBusy):
		return apigen.SyncDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DIRECTORY_BUSY",
			"A run of this directory is under way")}, nil
	case errors.Is(err, directory.ErrDisabled):
		return apigen.SyncDirectory409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("DIRECTORY_DISABLED",
			"The directory is disabled")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SyncDirectory200JSONResponse(toAPIRun(run)), nil
}

// ListDirectorySyncs implements GET /orgs/{orgId}/directories/{directoryId}/syncs.
func (s *Server) ListDirectorySyncs(ctx context.Context, req apigen.ListDirectorySyncsRequestObject) (apigen.ListDirectorySyncsResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, false)
	nf := apigen.ListDirectorySyncs404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListDirectorySyncs403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListDirectorySyncs400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	runs, next, err := s.Directories.ListRuns(ctx, req.OrgId, req.DirectoryId, p)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.DirectorySyncPage{Items: []apigen.DirectorySync{}}
	for _, r := range runs {
		out.Items = append(out.Items, toAPIRun(r))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListDirectorySyncs200JSONResponse(out), nil
}

// ListDirectoryGroups implements GET /orgs/{orgId}/directories/{directoryId}/groups.
func (s *Server) ListDirectoryGroups(ctx context.Context, req apigen.ListDirectoryGroupsRequestObject) (apigen.ListDirectoryGroupsResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, false)
	nf := apigen.ListDirectoryGroups404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListDirectoryGroups403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListDirectoryGroups400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	f := directory.GroupFilter{Q: deref(req.Params.Q), Unmapped: req.Params.Unmapped != nil && *req.Params.Unmapped}
	gs, next, err := s.Directories.ListGroups(ctx, req.OrgId, req.DirectoryId, f, p)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ListDirectoryGroups400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor or search.")}, nil
	case err != nil:
		return nil, err
	}
	out := apigen.DirectoryGroupPage{Items: []apigen.DirectoryGroup{}}
	for _, g := range gs {
		out.Items = append(out.Items, toAPIDirectoryGroup(g))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListDirectoryGroups200JSONResponse(out), nil
}

// MapDirectoryGroup implements PUT /orgs/{orgId}/directories/{directoryId}/groups/{directoryGroupId}.
func (s *Server) MapDirectoryGroup(ctx context.Context, req apigen.MapDirectoryGroupRequestObject) (apigen.MapDirectoryGroupResponseObject, error) {
	visible, allowed, err := s.directoriesCaller(ctx, req.OrgId, true)
	nf := apigen.MapDirectoryGroup404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.MapDirectoryGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	g, err := s.Directories.MapGroup(ctx, req.OrgId, req.DirectoryId, req.DirectoryGroupId, req.Body.GroupId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.MapDirectoryGroup400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"No such group in this organization.")}, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.MapDirectoryGroup409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("GROUP_ALREADY_MAPPED",
			"Another directory group already feeds this group")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.MapDirectoryGroup200JSONResponse(toAPIDirectoryGroup(g)), nil
}
