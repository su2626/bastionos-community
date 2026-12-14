// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	storepkg "github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// TestBackgroundTasksEndpoint covers GET /system/tasks (ADR-0128): those
// who watch the installation's operation see every task of the catalog,
// with the runs recorded; organization administrators are refused.
func TestBackgroundTasksEndpoint(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	a.user(storepkg.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(storepkg.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rec := tasks.New(a.db, nil)
	a.srv.Tasks = rec

	started := time.Now().Add(-2 * time.Second)
	rec.Done(ctx, tasks.LostConnections, started, 3, nil)
	rec.Done(ctx, tasks.LostConnections, started, 0, errors.New("database: timeout\nsecond line"))
	rec.Done(ctx, tasks.LostConnections, started, 1, nil)
	rec.Done(ctx, tasks.AccessEndNotice, started.Add(-3*time.Hour), 2, nil)

	type item struct {
		Name        string `json:"name"`
		Ran         bool   `json:"ran"`
		Late        bool   `json:"late"`
		LastOutcome string `json:"last_outcome"`
		LastCount   int64  `json:"last_count"`
		LastError   string `json:"last_error"`
		Runs        int64  `json:"runs"`
		Failures    int64  `json:"failures"`
	}
	for _, who := range []string{"root", "watcher"} {
		res := a.login(who).do(http.MethodGet, "/api/v1/system/tasks", "")
		expect(t, res, http.StatusOK, "")
		var got struct{ Items []item }
		if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != len(tasks.Catalog()) {
			t.Fatalf("%s: %d tasks", who, len(got.Items))
		}
		by := map[string]item{}
		for _, it := range got.Items {
			by[it.Name] = it
		}
		lost := by[tasks.LostConnections]
		if !lost.Ran || lost.LastOutcome != "ok" || lost.LastCount != 1 || lost.Runs != 3 || lost.Failures != 1 ||
			lost.LastError != "database: timeout" || lost.Late {
			t.Errorf("%s: lost connections %+v", who, lost)
		}
		if n := by[tasks.AccessEndNotice]; !n.Ran || n.Late {
			t.Errorf("%s: access end notice %+v", who, n)
		}
		if c := by[tasks.AuditCheckpoints]; c.Ran {
			t.Errorf("%s: a task that never ran: %+v", who, c)
		}
	}
	expect(t, a.login("alice").do(http.MethodGet, "/api/v1/system/tasks", ""), http.StatusForbidden, "FORBIDDEN")
}

// TestBackgroundTaskLate: a task that has not ended a run for more than
// twice its interval and five minutes is late.
func TestBackgroundTaskLate(t *testing.T) {
	a := newTestAPI(t)
	rec := tasks.New(a.db, nil)
	rec.Done(t.Context(), tasks.LostConnections, time.Now(), 0, nil)
	list, err := rec.List(t.Context(), time.Now().Add(8*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.Name == tasks.LostConnections && !x.Late {
			t.Errorf("not late: %+v", x)
		}
	}
}
