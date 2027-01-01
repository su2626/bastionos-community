// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package ext is where an Enterprise build plugs into the control plane
// (ADR-0098). The core holds only the extension points; their
// implementations live in bastionos-premium/enterprise/controlplane, a Go
// module nested under this module's path so that it can use the core's
// internal packages, built against the same core version.
//
// The zero Extensions is the Community build: every extension point is
// empty and the core behaves as Community.
package ext

import (
	"context"
	"io/fs"
	"net/http"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/api"
	"github.com/su2626/bastionos/services/controlplane/internal/leases"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// Builds.
const (
	BuildCommunity  = "community"
	BuildEnterprise = "enterprise"
)

// Extensions is what a build adds to the core.
type Extensions struct {
	// Build names the build: BuildCommunity or BuildEnterprise. Empty is
	// Community.
	Build string
	// Migrations hold the build's own schema changes, NNNN_name.sql at the
	// root, applied after the core's and recorded in
	// enterprise_schema_migrations. They only add: the core's schema is
	// never changed by them. Nil: none.
	Migrations fs.FS
	// Replicas is true for a build that runs several instances of the
	// control plane and of the gateways (ADR-0114), as LeaseMode says.
	// False: one instance of each serves, the one holding its kind's
	// lease.
	Replicas bool
	// LeaseMode, with Replicas, says from the license gate how many
	// instances of each service serve now (ADR-0143): every one, one
	// active and the others on standby, or one. Nil: one.
	LeaseMode func(features api.FeatureGate) func(ctx context.Context) (leases.Mode, error)
	// Setup runs once the core's server is built, before it serves. It
	// registers what the build adds. Nil: nothing.
	Setup func(Host) error
	// OnStandby runs while this control plane waits on standby for its
	// lease (ADR-0143), until ctx ends at take-over or shutdown: the
	// Enterprise build keeps the machine seen, so that the console lists
	// it on standby (ADR-0146). Nil: nothing.
	OnStandby func(ctx context.Context, a *app.App, db *store.DB)
}

// Host is what Setup reaches of the core.
type Host struct {
	App    *app.App
	Server *api.Server
	// DB is nil when no database is configured.
	DB *store.DB
	// Mux is the public mux, before the core's API is mounted on it.
	Mux *http.ServeMux
	// KV is OpenBao's key-value store of the control plane; nil without
	// OpenBao.
	KV *vault.KV
	// Seal encrypts what the build keeps in the database, as the second
	// factors are; nil when they are unavailable.
	Seal mfa.Sealer
	// PublicURL is the address users reach the console at
	// (BASTION_PUBLIC_URL), without a trailing slash; "" when unset.
	PublicURL string
}

// Name is the build's name, Community when unset.
func (x Extensions) Name() string {
	if x.Build == "" {
		return BuildCommunity
	}
	return x.Build
}
