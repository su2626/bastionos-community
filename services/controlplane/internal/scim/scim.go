// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package scim is the core's side of SCIM 2.0 provisioning from the
// identity providers (ADR-0103), an Enterprise Basic function (ADR-0098):
// the token an administrator issues to a provider, as the API speaks of
// it. The SCIM endpoints and their store are the Enterprise build's; the
// core holds none of them. With no Tokens (Community), the API answers
// EDITION_REQUIRED and nothing listens under Base.
package scim

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Base is where the SCIM endpoints live, one tree per identity provider.
const Base = "/api/v1/scim/v2"

// ErrNotFound is returned for a provider that is not in the organization.
var ErrNotFound = errors.New("scim: not found")

// TokenStatus says whether a provider holds a token.
type TokenStatus struct {
	Enabled    bool
	CreatedAt  *time.Time
	LastUsedAt *time.Time
}

// Tokens are the SCIM tokens of the identity providers, implemented by the
// Enterprise build.
type Tokens interface {
	// Token returns the token status of a provider of org.
	Token(ctx context.Context, org, provider uuid.UUID) (TokenStatus, error)
	// IssueToken replaces the provider's token and returns the new one,
	// shown once.
	IssueToken(ctx context.Context, org, provider uuid.UUID, by iam.User) (string, error)
	// RevokeToken removes the provider's token.
	RevokeToken(ctx context.Context, org, provider uuid.UUID) error
}
