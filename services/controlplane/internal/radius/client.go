// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package radius is the core's side of the RADIUS second factor (ADR-0102),
// an Enterprise Basic function (ADR-0098): its installation-wide settings,
// with the shared secret sealed like the TOTP seeds. Sending a code to the
// servers (RFC 2865, RFC 3579) is the Enterprise build's (Store.Send). In
// the Community build, settings turned on stay turned on until an
// administrator turns them off, and every code is refused as unavailable
// meanwhile: a password alone never opens a session.
package radius

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultPort is the RADIUS authentication port.
const DefaultPort = "1812"

// Errors.
var (
	// ErrRejected: the server answered Access-Reject.
	ErrRejected = errors.New("radius: code rejected")
	// ErrChallenge: the server asked for more (Access-Challenge), which
	// the gateway does not support (ADR-0102).
	ErrChallenge = errors.New("radius: the server asked for a challenge")
	// ErrUnreachable: no server answered in time.
	ErrUnreachable = errors.New("radius: no server answered")
	// ErrInvalid: the user name or the code cannot be sent.
	ErrInvalid = errors.New("radius: invalid user name or code")
)

// Config is how to reach the servers.
type Config struct {
	// Servers are host:port addresses, tried in order: the next one only
	// when the previous one does not answer.
	Servers []string
	Secret  []byte
	// NASIdentifier names BastionOS to the servers.
	NASIdentifier string
	// Timeout is how long one server has to answer, over all its tries.
	Timeout time.Duration
}

// SplitServer checks a server address, host or host:port, and returns it
// as host:port.
func SplitServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 255 {
		return "", ErrInvalid
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), DefaultPort
	}
	if host == "" || strings.ContainsAny(host, " /@?#") {
		return "", ErrInvalid
	}
	var p int
	if _, err := fmt.Sscanf(port, "%d", &p); err != nil || p < 1 || p > 65535 || fmt.Sprint(p) != port {
		return "", ErrInvalid
	}
	return net.JoinHostPort(host, port), nil
}
