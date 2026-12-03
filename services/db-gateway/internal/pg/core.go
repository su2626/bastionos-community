// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import "github.com/su2626/bastionos/services/db-gateway/internal/dbcore"

// ControlPlane is the gateway API of the control plane (package dbcore,
// shared with the other protocols of the gateway).
type ControlPlane = dbcore.ControlPlane

// Grant is an allowed connection.
type Grant = dbcore.Grant

// CommandItem is one statement of a connection.
type CommandItem = dbcore.CommandItem

// APIError is a refusal of the control plane.
type APIError = dbcore.APIError

// HTTPControlPlane calls the gateway API over the internal mTLS client.
type HTTPControlPlane = dbcore.HTTPControlPlane

// Unwrapper opens a credential wrapped for this gateway.
type Unwrapper = dbcore.Unwrapper

// Upstream says how the gateway protects its link to database servers.
type Upstream = dbcore.Upstream

// Modes of the link to servers and reasons a connection ends with, from
// package dbcore.
const (
	UpstreamPrefer     = dbcore.UpstreamPrefer
	UpstreamRequire    = dbcore.UpstreamRequire
	UpstreamVerifyFull = dbcore.UpstreamVerifyFull

	ReasonTerminated       = dbcore.ReasonTerminated
	ReasonControlPlaneLost = dbcore.ReasonControlPlaneLost
	ReasonExpired          = dbcore.ReasonExpired
)

// Code returns the API error code of err, or "".
func Code(err error) string { return dbcore.Code(err) }
