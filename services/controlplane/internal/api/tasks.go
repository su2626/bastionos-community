// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// ListBackgroundTasks implements GET /system/tasks (ADR-0128): the
// background tasks of the installation and their last run, for those who
// watch its operation.
func (s *Server) ListBackgroundTasks(ctx context.Context, _ apigen.ListBackgroundTasksRequestObject) (apigen.ListBackgroundTasksResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallOperationsRead) {
		return apigen.ListBackgroundTasks403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	out := apigen.ListBackgroundTasks200JSONResponse{Headers: apigen.ListBackgroundTasks200ResponseHeaders{CacheControl: &noStore}}
	out.Body.Items = []apigen.BackgroundTask{}
	if s.Tasks == nil {
		return out, nil
	}
	list, err := s.Tasks.List(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	for _, t := range list {
		item := apigen.BackgroundTask{Name: apigen.BackgroundTaskName(t.Name), EverySeconds: int(t.Every / time.Second),
			Ran: t.Ran, Late: t.Late, Runs: t.Runs, Failures: t.Failures, LastFailureAt: t.LastFailureAt}
		if t.Ran {
			started, ended, count := t.LastStarted, t.LastEnded, t.LastCount
			outcome := apigen.BackgroundTaskLastOutcome(t.LastOutcome)
			item.LastStartedAt, item.LastEndedAt, item.LastCount, item.LastOutcome = &started, &ended, &count, &outcome
		}
		if t.LastError != "" {
			msg := t.LastError
			item.LastError = &msg
		}
		out.Body.Items = append(out.Body.Items, item)
	}
	return out, nil
}
