// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/timesync"
)

// The hosts' time synchronization (ADR-0156): chosen in the console,
// applied on each host by the bastionos command, which reports back.

func (s *Server) timeSyncCaller(ctx context.Context, perm authz.Permission) (caller, bool, error) {
	if s.TimeSync == nil {
		return caller{}, false, errors.New("time sync not configured")
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(perm), nil
}

func (s *Server) toAPITimeSync(ctx context.Context, st timesync.Settings) (apigen.TimeSync, error) {
	hosts, err := s.TimeSync.Hosts(ctx)
	if err != nil {
		return apigen.TimeSync{}, err
	}
	now := time.Now()
	out := apigen.TimeSync{Mode: apigen.TimeSyncMode(st.Mode), Sources: st.Sources, DefaultPools: timesync.DefaultPools,
		Hosts: make([]apigen.TimeSyncHost, 0, len(hosts)), UpdatedAt: st.UpdatedAt}
	if st.UpdatedByName != "" {
		out.UpdatedBy = &st.UpdatedByName
	}
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	for _, h := range hosts {
		out.Hosts = append(out.Hosts, apigen.TimeSyncHost{Node: h.Node, ReportedAt: h.ReportedAt, Current: h.Current(now),
			Daemon: apigen.TimeSyncHostDaemon(h.Daemon), Managed: h.Managed, Synchronized: h.Synchronized,
			Source: opt(h.Source), OffsetMs: h.OffsetMS, Error: opt(h.Error)})
	}
	return out, nil
}

const timeSyncInvalid = "Invalid settings: host with no source, or pools or servers with 1 to 10 sources, each an IPv4 or IPv6 address " +
	"or a DNS name without a port, without repeats."

// GetTimeSync implements GET /installation/time-sync.
func (s *Server) GetTimeSync(ctx context.Context, _ apigen.GetTimeSyncRequestObject) (apigen.GetTimeSyncResponseObject, error) {
	_, ok, err := s.timeSyncCaller(ctx, authz.InstallSystemRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetTimeSync403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.TimeSync.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.toAPITimeSync(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.GetTimeSync200JSONResponse(out), nil
}

// SetTimeSync implements PUT /installation/time-sync.
func (s *Server) SetTimeSync(ctx context.Context, req apigen.SetTimeSyncRequestObject) (apigen.SetTimeSyncResponseObject, error) {
	c, ok, err := s.timeSyncCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetTimeSync403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.TimeSync.Set(ctx, string(req.Body.Mode), req.Body.Sources, c.user)
	switch {
	case errors.Is(err, timesync.ErrInvalidSettings):
		return apigen.SetTimeSync400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(timeSyncInvalid)}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("time sync changed", "by", c.user.ID, "mode", st.Mode, "sources", len(st.Sources))
	out, err := s.toAPITimeSync(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.SetTimeSync200JSONResponse(out), nil
}

// ForgetTimeSyncHost implements DELETE /installation/time-sync/hosts/{node}.
func (s *Server) ForgetTimeSyncHost(ctx context.Context, req apigen.ForgetTimeSyncHostRequestObject) (apigen.ForgetTimeSyncHostResponseObject, error) {
	c, ok, err := s.timeSyncCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.ForgetTimeSyncHost403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	found, err := s.TimeSync.Forget(ctx, req.Node)
	if err != nil {
		return nil, err
	}
	if !found {
		return apigen.ForgetTimeSyncHost404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	s.Log.Info("time sync host forgotten", "by", c.user.ID, "node", req.Node)
	return apigen.ForgetTimeSyncHost204Response{}, nil
}
