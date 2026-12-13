// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sshca makes the script that has a Linux server trust an
// organization's SSH certificate authority (ADR-0120).
package sshca

import (
	_ "embed"
	"regexp"
	"strings"
)

//go:embed script.sh
var script string

// keyRE accepts a public key line as openbao.SSHAuthority gives it: a key
// type, base64 and a comment of letters, digits and '-'. Nothing a single
// quote of the shell would not keep as it is.
var keyRE = regexp.MustCompile(`^[a-z0-9@.-]+ [A-Za-z0-9+/=]+( [A-Za-z0-9-]+)?$`)

// orgRE accepts an organization ID.
var orgRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SetupScript is the script for the organization org whose authority's
// public key is publicKey. It is "" for a key or an ID it would not
// quote safely, which openbao never gives.
func SetupScript(org, publicKey string) string {
	if !keyRE.MatchString(publicKey) || !orgRE.MatchString(org) {
		return ""
	}
	return strings.NewReplacer("@KEY@", publicKey, "@ORG@", org).Replace(script)
}
