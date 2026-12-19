// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package ext is where an Enterprise build plugs into the database gateway
// (ADR-0098, ADR-0111). The core holds only the extension point; its
// implementation lives in bastionos-premium/enterprise/db-gateway, a Go
// module nested under this module's path so that it can use the core's
// internal packages, built against the same core version.
//
// The zero Extensions is the Community build: the gateway has no SQL
// Server or Oracle Database listener, and its SQL workbench opens neither.
package ext

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/workbench"
)

// Builds.
const (
	BuildCommunity  = "community"
	BuildEnterprise = "enterprise"
)

// Extensions is what a build adds to the gateway.
type Extensions struct {
	// Build names the build: BuildCommunity or BuildEnterprise. Empty is
	// Community.
	Build string
	// Replicas is true for a build that runs several instances of the
	// gateway (ADR-0114). How many serve is the control plane's answer to
	// the gateway's lease, whatever the build (ADR-0143).
	Replicas bool
	// Setup runs once the core's listeners are started, before the SQL
	// workbench serves. It registers what the build adds. Nil: nothing.
	Setup func(Host) error
}

// Host is what Setup reaches of the gateway, as the core's listeners are
// built.
type Host struct {
	App *app.App
	// SQLServer and Oracle are the addresses of their listeners
	// (BASTION_DB_SQLSERVER_ADDR, BASTION_DB_ORACLE_ADDR); "" for none.
	SQLServer, Oracle string
	// Serve starts the listener name on addr with run, and for the
	// protocols the workbench opens through the gateway (workbench
	// protocols), an in-memory one for the workbench too.
	Serve func(name, addr, serverTLS string, run func(context.Context, net.Listener) error) error
	// ControlPlane is the gateway API for protocol.
	ControlPlane func(protocol string) *dbcore.HTTPControlPlane
	Vault        *openbao.Client
	// TLS is what clients are served.
	TLS                   *tls.Config
	Log                   *slog.Logger
	ControlPlaneLossLimit time.Duration
	// Upstream is the link to database servers.
	Upstream    dbcore.Upstream
	ParamValues dbcore.ParamValues
	// Workbench is the SQL workbench; nil without BASTION_DB_WEB_ADDR.
	Workbench *workbench.Server
	// Rotation registers the engine that rotates the passwords of a
	// protocol's accounts (ADR-0139).
	Rotation func(protocol string, e dbcore.RotationEngine)
}

// Name is the build's name, Community when unset.
func (x Extensions) Name() string {
	if x.Build == "" {
		return BuildCommunity
	}
	return x.Build
}
