// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package ext is where an Enterprise build plugs into the SSH gateway
// (ADR-0098, ADR-0111). The core holds only the extension point; its
// implementation lives in bastionos-premium/enterprise/ssh-gateway, a Go
// module nested under this module's path so that it can use the core's
// internal packages, built against the same core version.
//
// The zero Extensions is the Community build: the gateway holds no links
// of site connectors and accepts no connection from a relay entry.
package ext

import (
	"net"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/proxy"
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
	// Setup runs once the SSH listener's server is built, before anything
	// is served. It registers what the build adds. Nil: nothing.
	Setup func(Host) error
}

// Host is what Setup reaches of the gateway.
type Host struct {
	App *app.App
	// Server is the SSH listener's server; Setup may set its Connectors
	// and its Relay. Its Live is nil without session recording.
	Server *proxy.Server
	// CP is the control plane over internal mTLS; Setup sets its
	// Connectors when it holds links of site connectors.
	CP *proxy.HTTPControlPlane
	// MTLS is the internal mTLS source.
	MTLS *mtls.Source
	// Gate refuses new connections once the gateway drains (ADR-0059).
	Gate *drain.Gate
	// Listen opens a TCP listener, as the gateway's own listeners are.
	Listen func(addr string) (net.Listener, error)
}

// Name is the build's name, Community when unset.
func (x Extensions) Name() string {
	if x.Build == "" {
		return BuildCommunity
	}
	return x.Build
}
