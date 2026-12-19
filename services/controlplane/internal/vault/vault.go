// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package vault stores account secrets in OpenBao KV v2 for the control
// plane (EP-SEC-02). It implements inventory.Vault on the component's
// authenticated OpenBao client; errors never quote secret material.
package vault

import (
	"context"
	"errors"
	"fmt"

	"github.com/openbao/openbao/api/v2"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
)

// KV is the KV v2 engine at the configured mount.
type KV struct{ c *openbao.Client }

// New returns the vault on an authenticated client.
func New(c *openbao.Client) *KV { return &KV{c: c} }

// Write stores data as a new version at path.
func (k *KV) Write(ctx context.Context, path string, data map[string]any) (int, error) {
	s, err := k.c.KV().Put(ctx, path, data)
	if err != nil {
		return 0, scrub("write", err)
	}
	if s == nil || s.VersionMetadata == nil || s.VersionMetadata.Version < 1 {
		return 0, errors.New("openbao: write returned no version")
	}
	return s.VersionMetadata.Version, nil
}

// DestroyBefore destroys the versions of path older than keep that are not
// destroyed yet.
func (k *KV) DestroyBefore(ctx context.Context, path string, keep int) error {
	versions, err := k.c.KV().GetVersionsAsList(ctx, path)
	if err != nil {
		return scrub("list versions", err)
	}
	var old []int
	for _, v := range versions {
		if v.Version < keep && !v.Destroyed {
			old = append(old, v.Version)
		}
	}
	if len(old) == 0 {
		return nil
	}
	return scrub("destroy", k.c.KV().Destroy(ctx, path, old))
}

// DestroyAll removes path and every version of it. Removing a path that
// does not exist succeeds.
func (k *KV) DestroyAll(ctx context.Context, path string) error {
	return scrub("delete", k.c.KV().DeleteMetadata(ctx, path))
}

// DestroyVersions destroys versions of path.
func (k *KV) DestroyVersions(ctx context.Context, path string, versions []int) error {
	if len(versions) == 0 {
		return nil
	}
	return scrub("destroy", k.c.KV().Destroy(ctx, path, versions))
}

// Read returns version of the secret at path. Only directory bind
// passwords are read by the control plane itself (ADR-0029); account
// secrets go to the gateways wrapped.
func (k *KV) Read(ctx context.Context, path string, version int) (map[string]any, error) {
	s, err := k.c.KV().GetVersion(ctx, path, version)
	if err != nil {
		return nil, scrub("read", err)
	}
	if s == nil || s.Data == nil {
		return nil, errors.New("openbao: read returned no data")
	}
	return s.Data, nil
}

// Wrap reads version of the secret at path with response wrapping, for
// delivery to a gateway (EP-SEC-03): the control plane gets a single-use
// token that lives at most a minute, never the material.
func (k *KV) Wrap(ctx context.Context, path string, version int) (openbao.WrappedSecret, error) {
	return k.c.WrapKV(ctx, path, version, openbao.MaxWrapTTL)
}

// ErrNotFound is a read of a secret that does not exist.
var ErrNotFound = errors.New("openbao: secret not found")

// scrub keeps only the operation and the status of a failure: OpenBao
// error bodies can echo request content.
func scrub(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("openbao %s: %w", op, err)
	}
	if errors.Is(err, api.ErrSecretNotFound) {
		return fmt.Errorf("openbao %s: %w", op, ErrNotFound)
	}
	var resp *api.ResponseError
	if errors.As(err, &resp) {
		return fmt.Errorf("openbao %s: HTTP %d", op, resp.StatusCode)
	}
	return fmt.Errorf("openbao %s failed", op)
}
