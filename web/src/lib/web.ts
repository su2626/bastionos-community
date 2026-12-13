// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Schemas } from './http';

type Asset = Pick<Schemas['Asset'], 'address' | 'protocols' | 'web'>;

/** The address the browser opens first (ADR-0125). */
export function webAddress(asset: Asset): string {
  const scheme = asset.web?.scheme ?? 'https';
  const port = asset.protocols.find((p) => p.name === 'web')?.port ?? (scheme === 'https' ? 443 : 80);
  const host = asset.address.includes(':') ? `[${asset.address}]` : asset.address;
  const defaultPort = (scheme === 'https' && port === 443) || (scheme === 'http' && port === 80);
  return `${scheme}://${host}${defaultPort ? '' : `:${String(port)}`}${asset.web?.path ?? '/'}`;
}
