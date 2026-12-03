// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Sealing during a full freeze (ADR-0047).

// SealPath is the path the control plane needs to seal OpenBao. It is in
// the policy only with Config.AllowSeal: a token that holds it can deny
// every secret to everyone who uses that OpenBao.
const SealPath = "sys/seal"

// SealStatus is what OpenBao reports about its seal.
type SealStatus struct {
	Sealed bool
	// Progress is the number of unseal keys given so far, Threshold the
	// number needed.
	Progress, Threshold int
}

// sealSettle is how long OpenBao must stay sealed (or without an active
// node) before Seal reports success, and sealPause the wait between two
// attempts. In a cluster, sealing the active node lets a standby take
// over: it is sealed in turn.
var sealSettle, sealPause = 3 * time.Second, 500 * time.Millisecond

// Seal seals OpenBao with the client's token, which needs update and sudo
// on sys/seal. It seals again whenever another node takes over, until
// none answers unsealed for a few seconds or ctx ends.
func (c *Client) Seal(ctx context.Context) error {
	var sealedSince time.Time
	sealed := false
	for {
		err := c.api.Sys().SealWithContext(ctx)
		switch {
		case err == nil:
			sealed, sealedSince = true, time.Time{}
		case sealed && ctx.Err() == nil && Unreachable(scrub(err)):
			// Sealed, or no active node: nothing left to seal for now.
			if sealedSince.IsZero() {
				sealedSince = time.Now()
			}
			if time.Since(sealedSince) >= sealSettle {
				return nil
			}
		case sealed && ctx.Err() != nil:
			// Out of time while watching for a standby: the node asked was
			// sealed.
			return nil
		default:
			return scrub(err)
		}
		select {
		case <-ctx.Done():
			if sealed {
				return nil
			}
			return ctx.Err()
		case <-time.After(sealPause):
		}
	}
}

// CanSeal reports whether the client's token may seal OpenBao.
func (c *Client) CanSeal(ctx context.Context) (bool, error) {
	caps, err := capabilities(ctx, c.api, []string{SealPath})
	if err != nil {
		return false, err
	}
	g := caps[SealPath]
	if slices.Contains(g, "deny") {
		return false, nil
	}
	return slices.Contains(g, "root") || (slices.Contains(g, "update") && slices.Contains(g, "sudo")), nil
}

// SealStatus asks OpenBao for its seal state; it needs no token.
func (c *Client) SealStatus(ctx context.Context) (SealStatus, error) {
	st, err := c.api.Sys().SealStatusWithContext(ctx)
	if err != nil {
		return SealStatus{}, scrub(err)
	}
	if st == nil {
		return SealStatus{}, errors.New("openbao: empty seal status")
	}
	return SealStatus{Sealed: st.Sealed, Progress: st.Progress, Threshold: st.T}, nil
}

// Unseal sends one unseal key to OpenBao and returns the state after it;
// it needs no token. The key is never logged, and the error keeps only
// the status (scrub).
func (c *Client) Unseal(ctx context.Context, key string) (SealStatus, error) {
	st, err := c.api.Sys().UnsealWithContext(ctx, key)
	if err != nil {
		return SealStatus{}, scrub(err)
	}
	if st == nil {
		return SealStatus{}, errors.New("openbao: empty seal status")
	}
	return SealStatus{Sealed: st.Sealed, Progress: st.Progress, Threshold: st.T}, nil
}
