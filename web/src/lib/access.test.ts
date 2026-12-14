// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { endsSoon, type AccessAsset } from './access';

const now = Date.parse('2026-12-14T12:00:00Z');
const day = 24 * 3600 * 1000;
const at = (days: number) => new Date(now + days * day).toISOString();

function asset(...ends: (string | undefined)[]): AccessAsset {
  return {
    id: 'a',
    name: 'web-01',
    address: '10.0.0.1',
    platform: 'linux',
    tags: [],
    access: ends.map((e, i) => ({
      protocol: i === 0 ? 'ssh' : 'sftp',
      port: 22,
      accounts: [{ id: 'c', username: 'root', credential_type: 'password', privileged: false, actions: ['connect'], ...(e ? { ends_at: e } : {}) }],
    })),
  };
}

describe('endsSoon (ADR-0127)', () => {
  it('shows an end within a week', () => {
    expect(endsSoon(asset(at(3)), 'c', now)).toBe(at(3));
  });
  it('ignores a far end, a past end and no end', () => {
    expect(endsSoon(asset(at(10)), 'c', now)).toBeUndefined();
    expect(endsSoon(asset(at(-1)), 'c', now)).toBeUndefined();
    expect(endsSoon(asset(undefined), 'c', now)).toBeUndefined();
  });
  it('takes the latest end over the protocols, none when one never ends', () => {
    expect(endsSoon(asset(at(1), at(4)), 'c', now)).toBe(at(4));
    expect(endsSoon(asset(at(1), undefined), 'c', now)).toBeUndefined();
  });
});
