// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { editionKey, licenseNotice, type LicenseState } from './license';

const now = new Date('2026-11-24T12:00:00Z');

function state(status: LicenseState['status'], notAfter: string): LicenseState {
  return {
    status,
    license: { not_after: notAfter, grace_until: '2027-01-15T00:00:00Z' },
  } as unknown as LicenseState;
}

describe('licenseNotice', () => {
  it('is silent without a license and far from the end', () => {
    expect(licenseNotice(undefined, now)).toBeUndefined();
    expect(licenseNotice({ status: 'none' } as LicenseState, now)).toBeUndefined();
    expect(licenseNotice(state('active', '2027-03-01T00:00:00Z'), now)).toBeUndefined();
  });
  it('warns 30 days ahead, in grace and once ended', () => {
    expect(licenseNotice(state('active', '2026-12-20T00:00:00Z'), now)).toEqual({ kind: 'ending', until: '2026-12-20T00:00:00Z' });
    expect(licenseNotice(state('grace', '2026-11-20T00:00:00Z'), now)).toEqual({ kind: 'grace', until: '2027-01-15T00:00:00Z' });
    expect(licenseNotice(state('expired', '2026-10-01T00:00:00Z'), now)).toEqual({ kind: 'ended' });
  });
});

describe('editionKey', () => {
  it('names the edition a refusal asks for', () => {
    expect(editionKey('standard')).toBe('license.tier.standard');
    expect(editionKey(undefined)).toBe('license.tier.basic');
  });
});
