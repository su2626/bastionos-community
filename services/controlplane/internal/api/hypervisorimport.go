// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"strings"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/hypervisor"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// The Community import of a hypervisor's machines (ADR-0121): read once
// with a credential that is not kept, then imported as the caller. The
// continuous synchronization of saved sources stays Infrastructure
// Discovery's (premium ADR-0004).

// hypervisors is the reader of hypervisors.
func (s *Server) hypervisors() *hypervisor.Reader {
	if s.Hypervisors != nil {
		return s.Hypervisors
	}
	return &hypervisor.Reader{}
}

// PreviewHypervisorImport implements POST /orgs/{orgId}/hypervisor-imports/preview.
func (s *Server) PreviewHypervisorImport(ctx context.Context, req apigen.PreviewHypervisorImportRequestObject) (apigen.PreviewHypervisorImportResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.PreviewHypervisorImport404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.PreviewHypervisorImport403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	r := s.hypervisors()
	if _, ok := hypervisor.NormalizeFingerprint(deref(b.Fingerprint)); (deref(b.Fingerprint) != "" && !ok) || !r.CheckURL(b.Url) ||
		!hypervisor.CheckCA(deref(b.CaPem)) || strings.TrimSpace(b.Username) == "" || deref(b.Secret) == "" {
		return apigen.PreviewHypervisorImport400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"The URL must be https://host[:port] (no path but /sdk, no user, query or fragment); the CA must hold PEM certificates; the fingerprint must be a SHA-256.")}, nil
	}
	kind := string(b.Kind)
	host := hypervisor.Host(b.Url)
	machines, err := r.List(ctx, hypervisor.Config{Kind: kind, URL: b.Url, CAPEM: deref(b.CaPem), Fingerprint: deref(b.Fingerprint),
		Username: strings.TrimSpace(b.Username), Secret: deref(b.Secret)})
	out := apigen.HypervisorPreview{Machines: []apigen.HypervisorMachine{}}
	var he *hypervisor.Error
	if errors.As(err, &he) {
		if aerr := s.Inventory.HypervisorRead(ctx, req.OrgId, kind, host, 0, he.Code); aerr != nil {
			return nil, aerr
		}
		e := struct {
			Certificate *apigen.HypervisorCertificate `json:"certificate,omitempty"`
			Code        string                        `json:"code"`
		}{Code: he.Code}
		if c := he.Certificate; c != nil {
			e.Certificate = &apigen.HypervisorCertificate{Fingerprint: c.Fingerprint, Subject: c.Subject, Issuer: c.Issuer, NotAfter: c.NotAfter, Names: c.Names}
			if e.Certificate.Names == nil {
				e.Certificate.Names = []string{}
			}
		}
		out.Error = &e
		return apigen.PreviewHypervisorImport200JSONResponse(out), nil
	} else if err != nil {
		return nil, err
	}
	// What was imported before, and the names taken.
	imported := map[string]inventory.ModuleAsset{}
	taken := map[string]bool{}
	for start := 0; start < len(machines); start += inventory.MaxImportKeys {
		chunk := machines[start:min(start+inventory.MaxImportKeys, len(machines))]
		keys := make([]string, 0, len(chunk))
		names := make([]string, 0, len(chunk))
		for _, m := range chunk {
			keys = append(keys, m.Key)
			names = append(names, m.Name)
		}
		found, err := s.Inventory.ModuleAssets(ctx, req.OrgId, kind, keys)
		if err != nil {
			return nil, err
		}
		for _, a := range found {
			imported[a.Key] = a
		}
		byName, err := s.Inventory.NamesTaken(ctx, req.OrgId, names)
		if err != nil {
			return nil, err
		}
		for _, m := range chunk {
			if id, ok := byName[strings.ToLower(m.Name)]; ok && (imported[m.Key].AssetID != id) {
				taken[m.Key] = true
			}
		}
	}
	for _, m := range machines {
		am := apigen.HypervisorMachine{Key: m.Key, Name: m.Name, Address: m.Address, Platform: m.Platform,
			Type: apigen.HypervisorMachineType(m.Type), Power: m.Power, Host: m.Host, Description: m.Description}
		if a, ok := imported[m.Key]; ok {
			am.Asset = &struct {
				Id   apigen.UUID `json:"id"`
				Name string      `json:"name"`
			}{Id: a.AssetID, Name: a.Name}
		}
		if taken[m.Key] {
			t := true
			am.NameTaken = &t
		}
		out.Machines = append(out.Machines, am)
	}
	if len(machines) == 0 && s.Log != nil {
		// The hypervisor answered with no machine: often a token that cannot
		// see them (Proxmox Privilege Separation) rather than an empty
		// inventory. The UI shows the caller a hint; log it for the operator.
		s.Log.InfoContext(ctx, "hypervisor import read no machines", "kind", kind, "host", host)
	}
	if err := s.Inventory.HypervisorRead(ctx, req.OrgId, kind, host, len(machines), ""); err != nil {
		return nil, err
	}
	return apigen.PreviewHypervisorImport200JSONResponse(out), nil
}

// ImportHypervisorMachines implements POST /orgs/{orgId}/hypervisor-imports.
func (s *Server) ImportHypervisorMachines(ctx context.Context, req apigen.ImportHypervisorMachinesRequestObject) (apigen.ImportHypervisorMachinesResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ImportHypervisorMachines404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ImportHypervisorMachines403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	kind := string(b.Kind)
	if len(b.Machines) == 0 || len(b.Machines) > 500 || (kind != hypervisor.Proxmox && kind != hypervisor.VMware) {
		return apigen.ImportHypervisorMachines400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("From 1 to 500 machines of a Proxmox VE or VMware hypervisor.")}, nil
	}
	seen := map[string]bool{}
	for _, m := range b.Machines {
		if !strings.HasPrefix(m.Key, kind+"/") || seen[m.Key] {
			return apigen.ImportHypervisorMachines400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
				"Each machine's key starts with the kind of the hypervisor and appears once.")}, nil
		}
		seen[m.Key] = true
	}
	out := apigen.HypervisorImportResult{}
	type result = struct {
		AssetId *apigen.UUID                                `json:"asset_id,omitempty"`
		Code    *string                                     `json:"code,omitempty"`
		Key     string                                      `json:"key"`
		Outcome apigen.HypervisorImportResultResultsOutcome `json:"outcome"`
	}
	failed := func(key, code string) result {
		return result{Key: key, Outcome: apigen.HypervisorImportResultResultsOutcomeFailed, Code: &code}
	}
	stopped := false
	host := hypervisor.Host(deref(b.Url))
	for _, m := range b.Machines {
		if stopped {
			out.Results = append(out.Results, failed(m.Key, "NOT_TRIED"))
			continue
		}
		platform := m.Platform
		if p, err := s.assetClosed(ctx, &platform, nil); err != nil {
			return nil, err
		} else if p != nil {
			out.Results = append(out.Results, failed(m.Key, p.Code))
			continue
		}
		description := deref(m.Description)
		if description == "" && host != "" {
			description = "Imported from " + host
		}
		a, created, err := s.Inventory.ImportAsset(ctx, req.OrgId, kind, m.Key, inventory.AssetCreate{Name: m.Name, Address: m.Address,
			Platform: m.Platform, NodeID: idOrNil(b.NodeId), ZoneID: idOrNil(b.ZoneId), Description: description, Tags: deref(b.Tags)})
		switch {
		case errors.Is(err, inventory.ErrAssetLimit):
			stopped = true
			out.Results = append(out.Results, failed(m.Key, "ASSET_LIMIT_REACHED"))
		case errors.Is(err, iam.ErrConflict):
			out.Results = append(out.Results, failed(m.Key, "ASSET_NAME_TAKEN"))
		case errors.Is(err, iam.ErrInvalid):
			out.Results = append(out.Results, failed(m.Key, "VALIDATION_FAILED"))
		case errors.Is(err, iam.ErrNotFound):
			out.Results = append(out.Results, failed(m.Key, "NOT_FOUND"))
		case err != nil:
			return nil, err
		default:
			id := a.ID
			outcome := apigen.HypervisorImportResultResultsOutcomeUpdated
			if created {
				outcome = apigen.HypervisorImportResultResultsOutcomeCreated
			}
			out.Results = append(out.Results, result{Key: m.Key, Outcome: outcome, AssetId: &id})
		}
	}
	return apigen.ImportHypervisorMachines200JSONResponse(out), nil
}
