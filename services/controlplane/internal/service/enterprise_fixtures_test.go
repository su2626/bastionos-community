// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// customRole stores a custom role as the Enterprise build defines one
// (ADR-0045): the core keeps every role that exists working, in every
// build. It returns the role's ID.
func (a *testAPI) customRole(t *testing.T, org uuid.UUID, name string, perms ...string) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if err := a.db.InOrg(t.Context(), org, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO custom_roles (id, org_id, name, description, permissions) VALUES ($1, $2, $3, '', $4)`,
			id, org, name, perms)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id.String()
}

// enterpriseLinks stands for the Enterprise build's supervision link
// editor, so that the core's live monitoring is tested: it stores a link
// as given, without the editor's rules.
type enterpriseLinks struct{ db *store.DB }

func (e enterpriseLinks) AddSupervisionLink(ctx context.Context, org uuid.UUID, l authz.SupervisionLink, by uuid.UUID) (authz.SupervisionLink, error) {
	l.ID, l.OrgID = uuid.Must(uuid.NewV7()), org
	err := e.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO supervision_links (id, org_id, supervisor_user_id, supervisor_group_id, user_id, group_id, whole_org, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, l.ID, org, authz.NilIfZero(l.SupervisorUser), authz.NilIfZero(l.SupervisorGroup),
			authz.NilIfZero(l.User), authz.NilIfZero(l.Group), l.WholeOrg, authz.NilIfZero(by))
		return err
	})
	return l, authz.MapError(err)
}

// remoteGateways declares connectors and relays as the Enterprise build
// does (ADR-0111): the control plane's inventory of them is the core's,
// the programs and the gateway's listeners are the Enterprise build's.
func (a *testAPI) remoteGateways() { a.srv.RemoteGateways = true }

// databaseProtocols opens SQL Server and Oracle Database assets as the
// Enterprise build does (ADR-0111): their tokens and tickets are the
// core's, the protocol servers are the Enterprise build's.
func (a *testAPI) databaseProtocols() { a.srv.DatabaseProtocols = true }

// enterpriseOrganizations stands for the Enterprise build's creation of
// organizations (ADR-0113): it creates one as asked.
type enterpriseOrganizations struct{}

func (enterpriseOrganizations) CreateOrganizationTx(ctx context.Context, tx pgx.Tx, slug, displayName string) (iam.Organization, error) {
	return iam.CreateOrganizationTx(ctx, tx, slug, displayName)
}

// multiOrg creates organizations as the Enterprise build does (ADR-0113):
// Community has the one made at installation.
func (a *testAPI) multiOrg() { a.srv.Organizations = enterpriseOrganizations{} }

// community makes no organization, as the Community build (ADR-0113).
func (a *testAPI) community() { a.srv.Organizations = nil }
