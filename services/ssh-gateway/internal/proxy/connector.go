// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"net"
)

// Site connectors (ADR-0042): a connector at a customer's site dials the
// gateway and keeps a link open, through which the gateway reaches the
// assets of the connector's zones. The links are held by the Enterprise
// build (ADR-0111), through ConnectorDialer; the core holds what the
// gateway API speaks and routes a grant through its zone's connector.

// ConnectorDialer reaches the site of a connector: the Enterprise build's
// links. Dial opens a connection to addr at the site of connector id, and
// fails with ErrNoLink when this replica holds no link to it, or
// ErrConnectorRefused when the connector does not allow addr.
type ConnectorDialer interface {
	Dial(ctx context.Context, id, addr string) (net.Conn, error)
}

// ConnectorCP is what the links need of the control plane.
type ConnectorCP interface {
	// AttachConnector names the connector a token belongs to.
	AttachConnector(ctx context.Context, token string) (ConnectorLink, error)
	// ConnectorHostKey has the connector's host key trusted (its first
	// link) or checked; HOST_KEY_MISMATCH when it is another one.
	ConnectorHostKey(ctx context.Context, l ConnectorLink, key, address string) error
	// ConnectorsSeen reports the links held and returns those to drop.
	ConnectorsSeen(ctx context.Context, links []ConnectorSeen) ([]ConnectorSeen, error)
}

// ConnectorLink is the connector a token belongs to.
type ConnectorLink struct {
	ID           string `json:"id"`
	OrgID        string `json:"org_id"`
	Name         string `json:"name"`
	TokenVersion int    `json:"token_version"`
	HostKey      string `json:"host_key,omitempty"`
}

// ConnectorSeen is one link reported to the control plane.
type ConnectorSeen struct {
	OrgID        string `json:"org_id"`
	ID           string `json:"id"`
	TokenVersion int    `json:"token_version"`
	Address      string `json:"address,omitempty"`
}

// ConnectorRef names the connector a grant goes through.
type ConnectorRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

var (
	// ErrNoLink is returned when this replica holds no link to the grant's
	// connector.
	ErrNoLink = errors.New("no link to the site connector")
	// ErrConnectorRefused is returned when the connector does not allow the
	// destination.
	ErrConnectorRefused = errors.New("the site connector refused the destination")
)
