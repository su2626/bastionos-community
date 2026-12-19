// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
)

// Video exports of recordings (ADR-0136), made by Compliance Center and
// forwarded like its reports. They need recordings:export, a right of its
// own: a video is a copy that leaves the bastion. Making one needs the
// module entitled now; reading, downloading and removing stay open after
// expiry. An export is shown only to whoever oversees the session's user
// (ADR-0069), as the recording itself; the module also has the core check
// that for the member it reads the recording for.

var recordingExporters = []authz.Permission{authz.RecordingsExport}

func exportPath(id uuid.UUID, tail string) string {
	return "/orgs/{org}/recording-exports/" + id.String() + tail
}

// exportOwner is what the core reads of an export: whose session it is.
type exportOwner struct {
	ID      uuid.UUID `json:"id"`
	Session struct {
		UserID uuid.UUID `json:"user_id"`
	} `json:"session"`
}

// overseen reports whether the caller oversees the session's user of
// export id; it answers the module's refusal or a 404 itself otherwise.
func (s *Server) overseen(ctx context.Context, org, id uuid.UUID) (moduleAnswer, bool, error) {
	call := compliance(org, http.MethodGet, exportPath(id, ""))
	call.need, call.ok = recordingExporters, readOK
	m, err := s.forward(ctx, call)
	if err != nil || m.status != http.StatusOK {
		return m, false, err
	}
	var e exportOwner
	if err := json.Unmarshal(m.body, &e); err != nil {
		return moduleUnavailable(), false, nil
	}
	c, err := s.caller(ctx, org)
	if err != nil {
		return m, false, err
	}
	scope, err := s.oversight(ctx, org, c)
	if err != nil {
		return m, false, err
	}
	if !scope.Covers(e.Session.UserID) {
		return problemAnswer(errNotFound), false, nil
	}
	return m, true, nil
}

// ListRecordingExports implements GET /orgs/{orgId}/recording-exports.
func (s *Server) ListRecordingExports(ctx context.Context, req apigen.ListRecordingExportsRequestObject) (apigen.ListRecordingExportsResponseObject, error) {
	call := compliance(req.OrgId, http.MethodGet, "/orgs/{org}/recording-exports")
	call.query, call.need, call.ok = pageQuery(req.Params.Limit, req.Params.Cursor), recordingExporters, readOK
	if req.Params.ConnectionId != nil {
		call.query.Set("connection_id", req.Params.ConnectionId.String())
	}
	m, err := s.forward(ctx, call)
	if err != nil || m.status != http.StatusOK {
		return m, err
	}
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	scope, err := s.oversight(ctx, req.OrgId, c)
	if err != nil || scope.All {
		return m, err
	}
	// The exports of sessions outside the caller's scope are left out.
	var page struct {
		Items      []json.RawMessage `json:"items"`
		NextCursor string            `json:"next_cursor,omitempty"`
	}
	if err := json.Unmarshal(m.body, &page); err != nil {
		return moduleUnavailable(), nil
	}
	kept := []json.RawMessage{}
	for _, it := range page.Items {
		var e exportOwner
		if json.Unmarshal(it, &e) == nil && scope.Covers(e.Session.UserID) {
			kept = append(kept, it)
		}
	}
	page.Items = kept
	b, err := json.Marshal(page)
	if err != nil {
		return nil, err
	}
	return moduleAnswer{status: http.StatusOK, body: b}, nil
}

// CreateRecordingExport implements POST /orgs/{orgId}/recording-exports.
func (s *Server) CreateRecordingExport(ctx context.Context, req apigen.CreateRecordingExportRequestObject) (apigen.CreateRecordingExportResponseObject, error) {
	call := compliance(req.OrgId, http.MethodPost, "/orgs/{org}/recording-exports")
	call.write, call.need, call.ok = true, recordingExporters, startOK
	if req.Body != nil {
		call.body = req.Body
	}
	return s.forward(ctx, call)
}

// GetRecordingExport implements GET /orgs/{orgId}/recording-exports/{exportId}.
func (s *Server) GetRecordingExport(ctx context.Context, req apigen.GetRecordingExportRequestObject) (apigen.GetRecordingExportResponseObject, error) {
	m, _, err := s.overseen(ctx, req.OrgId, req.ExportId)
	return m, err
}

// DeleteRecordingExport implements DELETE /orgs/{orgId}/recording-exports/{exportId}.
func (s *Server) DeleteRecordingExport(ctx context.Context, req apigen.DeleteRecordingExportRequestObject) (apigen.DeleteRecordingExportResponseObject, error) {
	m, ok, err := s.overseen(ctx, req.OrgId, req.ExportId)
	if err != nil || !ok {
		return m, err
	}
	call := compliance(req.OrgId, http.MethodDelete, exportPath(req.ExportId, ""))
	call.need, call.ok = recordingExporters, deleteOK
	return s.forward(ctx, call)
}

// GetRecordingExportContent implements GET .../recording-exports/{exportId}/content:
// the video, streamed from the module as it reads it.
func (s *Server) GetRecordingExportContent(ctx context.Context, req apigen.GetRecordingExportContentRequestObject) (apigen.GetRecordingExportContentResponseObject, error) {
	m, ok, err := s.overseen(ctx, req.OrgId, req.ExportId)
	if err != nil || !ok {
		return m, err
	}
	call := compliance(req.OrgId, http.MethodGet, exportPath(req.ExportId, "/content"))
	call.need = recordingExporters
	mc, _, refused, err := s.prepare(ctx, call)
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return *refused, nil
	}
	res, answer, err := s.Modules.Stream(ctx, modules.ComplianceCenter, call.path, mc, "video/mp4") //nolint:bodyclose // the body is closed by videoContent once streamed
	if errors.Is(err, modules.ErrUnavailable) {
		s.Log.WarnContext(ctx, "premium module unavailable", "module", modules.ComplianceCenter, "error", err.Error())
		return moduleUnavailable(), nil
	} else if err != nil {
		return nil, err
	}
	if res == nil {
		if !slices.Contains(contentOK, answer.Status) {
			return moduleUnavailable(), nil
		}
		return moduleAnswer{status: answer.Status, body: answer.Body}, nil
	}
	return videoContent{res: res, id: req.ExportId}, nil
}

// videoContent streams a video as a download.
type videoContent struct {
	res *http.Response
	id  uuid.UUID
}

func (v videoContent) VisitGetRecordingExportContentResponse(w http.ResponseWriter) error {
	defer func() { _ = v.res.Body.Close() }()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "video/mp4")
	w.Header().Set("Content-Disposition", `attachment; filename="recording-export-`+v.id.String()+`.mp4"`)
	if n, err := strconv.ParseInt(v.res.Header.Get("Content-Length"), 10, 64); err == nil && n >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	}
	if sum := v.res.Header.Get("X-Content-SHA256"); len(sum) == 64 {
		w.Header().Set("X-Content-SHA256", sum)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	buf := make([]byte, 256<<10)
	for {
		n, err := v.res.Body.Read(buf)
		if n > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// The module cut its answer: so is this one, rather than end
			// a video that looks whole.
			panic(http.ErrAbortHandler)
		}
	}
}

func (m moduleAnswer) VisitListRecordingExportsResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitCreateRecordingExportResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetRecordingExportResponse(w http.ResponseWriter) error { return m.write(w) }
func (m moduleAnswer) VisitDeleteRecordingExportResponse(w http.ResponseWriter) error {
	return m.write(w)
}
func (m moduleAnswer) VisitGetRecordingExportContentResponse(w http.ResponseWriter) error {
	return m.write(w)
}
