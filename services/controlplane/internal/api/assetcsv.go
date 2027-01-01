// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// Assets in CSV (ADR-0131): the export and the import share one format,
// so a file exported, edited and imported changes what was edited.

// ExportAssetsCSV implements GET /orgs/{orgId}/asset-csv.
func (s *Server) ExportAssetsCSV(ctx context.Context, req apigen.ExportAssetsCSVRequestObject) (apigen.ExportAssetsCSVResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ExportAssetsCSV404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ExportAssetsCSV403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p := req.Params
	f := inventory.AssetFilter{Node: idOrNil(p.NodeId), Unfiled: isNilID(p.NodeId), Status: statusFilter(p.Status),
		Platform: deref(p.Platform), Search: deref(p.Q), Tags: deref(p.Tag), Zone: idOrNil(p.ZoneId)}
	// A byte order mark: spreadsheets read the file as UTF-8. The
	// inventory of an organization fits in memory, and a failure is then
	// a clean status rather than a cut file.
	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf")
	w := csv.NewWriter(&buf)
	w.UseCRLF = true
	if err := w.Write(inventory.AssetCSVHeader); err != nil {
		return nil, err
	}
	if _, err := s.Inventory.ExportAssets(ctx, req.OrgId, f, w.Write); errors.Is(err, iam.ErrInvalid) {
		return apigen.ExportAssetsCSV400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid filter.")}, nil
	} else if err != nil {
		return nil, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	noStore := "no-store"
	name := `attachment; filename="bastionos-assets-` + time.Now().UTC().Format("20060102-150405") + `.csv"`
	return apigen.ExportAssetsCSV200TextcsvResponse{Body: &buf, ContentLength: int64(buf.Len()),
		Headers: apigen.ExportAssetsCSV200ResponseHeaders{CacheControl: &noStore, ContentDisposition: &name}}, nil
}

type assetCSVRow = struct {
	Action  apigen.AssetCSVImportResultRowsAction `json:"action"`
	AssetId *apigen.UUID                          `json:"asset_id,omitempty"`
	Code    *string                               `json:"code,omitempty"`
	Fields  *[]string                             `json:"fields,omitempty"`
	Line    int                                   `json:"line"`
	Name    string                                `json:"name"`
}

// importCode is the code of a row the store refused.
func importCode(err error) string {
	switch {
	case errors.Is(err, inventory.ErrAssetLimit):
		return "ASSET_LIMIT_REACHED"
	case errors.Is(err, inventory.ErrNotTried):
		return "NOT_TRIED"
	case errors.Is(err, iam.ErrConflict):
		return "ASSET_NAME_TAKEN"
	case errors.Is(err, iam.ErrNotFound):
		return "NOT_FOUND"
	case errors.Is(err, inventory.ErrJumpInvalid):
		return inventory.CSVZoneNotAllowed
	case errors.Is(err, iam.ErrInvalid):
		return "VALIDATION_FAILED"
	}
	return ""
}

// ImportAssetsCSV implements POST /orgs/{orgId}/asset-csv.
func (s *Server) ImportAssetsCSV(ctx context.Context, req apigen.ImportAssetsCSVRequestObject) (apigen.ImportAssetsCSVResponseObject, error) {
	c, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ImportAssetsCSV404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ImportAssetsCSV403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	rows, err := inventory.ParseAssetCSV([]byte(b.Csv))
	var bad *inventory.ErrCSV
	if errors.As(err, &bad) {
		return apigen.ImportAssetsCSV400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(bad.Reason)}, nil
	} else if err != nil {
		return nil, err
	}
	closed := func(platform string, protocols []inventory.Protocol) (string, error) {
		ps := make([]apigen.Protocol, 0, len(protocols))
		for _, p := range protocols {
			ps = append(ps, apigen.Protocol{Name: p.Name, Port: p.Port})
		}
		var pl *string
		if platform != "" {
			pl = &platform
		}
		p, err := s.assetClosed(ctx, pl, &ps)
		if err != nil || p == nil {
			return "", err
		}
		return p.Code, nil
	}
	dryRun := deref(b.DryRun)
	plan, err := s.Inventory.PlanAssetImport(ctx, req.OrgId, rows, deref(b.UpdateExisting),
		c.may(authz.AssetsDisable, authz.InstallOrgsWrite), closed)
	if err != nil {
		return nil, err
	}
	var ids []apigen.UUID
	var errs []error
	if !dryRun {
		ids, errs = s.Inventory.ApplyAssetImport(ctx, req.OrgId, plan)
		for _, e := range errs {
			if e != nil && importCode(e) == "" {
				return nil, e
			}
		}
	}
	out := apigen.AssetCSVImportResult{DryRun: dryRun, Rows: []assetCSVRow{}, NewNodes: []string{}}
	for _, n := range plan.NewNodes {
		path := ""
		for i, s := range n {
			if i > 0 {
				path += "/"
			}
			path += s
		}
		out.NewNodes = append(out.NewNodes, path)
	}
	counts := map[string]int{}
	for i, p := range plan.Rows {
		r := assetCSVRow{Line: p.Row.Line, Name: p.Row.Name, Action: apigen.AssetCSVImportResultRowsAction(p.Action)}
		code := p.Code
		if !dryRun && errs[i] != nil {
			code = importCode(errs[i])
			r.Action = apigen.AssetCSVImportResultRowsAction(inventory.CSVFail)
		}
		if code != "" {
			r.Code = &code
		}
		id := p.Asset
		if !dryRun {
			id = ids[i]
		}
		if id != (apigen.UUID{}) && r.Action != apigen.AssetCSVImportResultRowsAction(inventory.CSVFail) {
			r.AssetId = &id
		}
		if len(p.Fields) > 0 && r.Action == apigen.AssetCSVImportResultRowsAction(inventory.CSVUpdate) {
			fields := p.Fields
			r.Fields = &fields
		}
		counts[string(r.Action)]++
		out.Rows = append(out.Rows, r)
	}
	if err := s.Inventory.AssetImported(ctx, req.OrgId, counts, dryRun); err != nil {
		return nil, err
	}
	return apigen.ImportAssetsCSV200JSONResponse(out), nil
}
