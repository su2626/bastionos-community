// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Community holds one organization (ADR-0113). An installation that holds
// several, made under an Enterprise license that has since ended or run by
// Community images, keeps every one readable and reachable but only one
// that grows (ADR-0116): its first organization by creation, beside the
// system organization. The others refuse new configuration; access with
// what exists, LDAP and AD, audit, recordings and sessions are untouched.

// OrgReadOnly reports whether org is one of those organizations now.
func (s *Server) OrgReadOnly(ctx context.Context, org uuid.UUID) (bool, error) {
	if org == store.SystemOrgID || s.IAM == nil {
		return false, nil
	}
	closed, err := s.featureClosed(ctx, license.FeatureMultiOrg)
	if err != nil || closed == nil {
		return false, err
	}
	first, ok, err := s.IAM.FirstOrganization(ctx)
	if err != nil {
		return false, err
	}
	return !ok || first != org, nil
}

// readOnlyOrgAllowed are the changes an organization made read-only by
// ADR-0116 still takes. Core privileged access never depends on a license
// (docs/ENGINEERING-RULES.md): connecting, its tickets and tokens, approving access,
// rotating and replacing the secrets of existing accounts, ending or
// refusing access, freezes, and every LDAP and Active Directory operation
// (never gated by an edition) stay possible. What stays refused is growing
// the organization: new assets, accounts, members, groups, policies,
// templates and their changes.
// Keys are operation IDs as the router reports them, capitalized.
var readOnlyOrgAllowed = map[string]bool{
	// Connecting with what exists.
	"CreateTerminalTicket": true,
	"CreateDatabaseToken":  true,
	"CreateAdhocRun":       true,
	"CreateAdhocTickets":   true,
	"CreateShareTicket":    true,
	"CreateMonitorTicket":  true,
	"CreateAccessRequest":  true,
	"ApproveAccessRequest": true,
	"ApproveCommandReview": true,
	"SimulateAccess":       true,
	"SimulateCommand":      true,
	// Ending or refusing access, security controls.
	"TerminateConnection": true,
	"RevokeDatabaseToken": true,
	"RevokeShare":         true,
	"CreateFreeze":        true,
	"LiftFreeze":          true,
	"DenyAccessRequest":   true,
	"CancelAccessRequest": true,
	"RevokeAccessRequest": true,
	"DenyCommandReview":   true,
	"DenyAssetDeletion":   true,
	"CancelAssetDeletion": true,
	"RemoveMember":        true,
	"RemoveGroupMember":   true,
	"DeleteRoleBinding":   true,
	"SetMemberPassword":   true,
	// Secrets of existing accounts.
	"SetAccountSecret":       true,
	"RotateAccountPassword":  true,
	"ResolveAccountRotation": true,
	// LDAP and Active Directory are never gated by an edition.
	"CreateDirectory":        true,
	"UpdateDirectory":        true,
	"DeleteDirectory":        true,
	"SetDirectoryBindSecret": true,
	"TestDirectory":          true,
	"SyncDirectory":          true,
	"MapDirectoryGroup":      true,
	// The organization's own settings (renaming, disabling it).
	"UpdateOrganization": true,
}

// readOnlyOrgProblem is the refusal of a change in such an organization.
func readOnlyOrgProblem() apigen.Problem {
	p := editionRequired(license.FeatureMultiOrg)
	d := "Community keeps one organization usable: this one is read-only. Its data is kept as it is. " +
		"An Enterprise Standard license opens it again; or disable the first organization to use this one instead."
	p.Detail = &d
	return p
}

// readOnlyOrgWrite reports whether the request changes an organization
// that is read-only (ADR-0116). Disabling something stays possible.
func (s *Server) readOnlyOrgWrite(r *http.Request, operationID string, params map[string]string) (bool, error) {
	if safeMethod(r.Method) || readOnlyOrgAllowed[operationID] {
		return false, nil
	}
	org, err := uuid.Parse(params["orgId"])
	if err != nil {
		return false, nil
	}
	ro, err := s.OrgReadOnly(r.Context(), org)
	if err != nil || !ro {
		return false, err
	}
	off, err := disableOnly(r)
	return !off, err
}
