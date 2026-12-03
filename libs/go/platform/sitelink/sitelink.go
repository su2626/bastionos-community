// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sitelink holds what a site connector and the SSH gateway agree
// on to open a link (ADR-0042).
//
// The connector dials the gateway with TLS and sends one line, Hello and
// its token. The gateway answers one line, Accepted or Refused, and never
// says why. After Accepted the two speak SSH inside TLS with the roles
// reversed: the connector is the server, the gateway the client.
package sitelink

import (
	"errors"
	"io"
	"strings"
)

const (
	// Hello starts the line a connector sends, followed by its token.
	Hello = "BASTION-CONNECTOR/1 "
	// Accepted is the gateway's answer to a connector it knows.
	Accepted = "OK"
	// Refused is its answer to any other; it never says why.
	Refused = "NO"
	// MaxLine bounds a line, its end included.
	MaxLine = 512
	// User is the SSH user the gateway signs in as on a connector. The
	// gateway is identified by its TLS certificate, the connector by its
	// token and its host key: SSH authentication carries nothing more.
	User = "bastionos-gateway"
	// KeepAlive is the global request the gateway sends on an idle link.
	KeepAlive = "keepalive@bastion-os.com"
)

// ErrLine is returned for a line that is too long or has no end.
var ErrLine = errors.New("sitelink: malformed line")

// ReadLine reads one line of at most MaxLine bytes from r, one byte at a
// time so that nothing after the line is consumed. The end of line is not
// returned.
func ReadLine(r io.Reader) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for len(line) < MaxLine {
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[0])
	}
	return "", ErrLine
}

// Token returns the token of a connector's first line.
func Token(line string) (string, bool) {
	token, ok := strings.CutPrefix(line, Hello)
	if !ok || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}
