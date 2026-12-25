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
  it('tells a revocation and a missing contact, before a distant end', () => {
    const active = state('active', '2027-03-01T00:00:00Z');
    const contact = { mode: 'connected', overdue: true, reporting_off: false, closes_at: '2026-12-02T00:00:00Z' } as const;
    expect(licenseNotice({ status: 'invalid', reason: 'revoked' } as LicenseState, now)).toEqual({ kind: 'revoked' });
    expect(licenseNotice({ status: 'invalid', reason: 'bad_signature' } as LicenseState, now)).toBeUndefined();
    expect(licenseNotice({ ...active, contact }, now)).toEqual({ kind: 'noContact', until: '2026-12-02T00:00:00Z' });
    expect(licenseNotice({ ...active, contact: { ...contact, overdue: false } }, now)).toBeUndefined();
    expect(licenseNotice({ ...active, contact, limited: 'no_contact' }, now)).toEqual({ kind: 'contactClosed' });
    const replaced = { ...contact, overdue: false, replaced_at: '2026-11-18T00:00:00Z' };
    expect(licenseNotice({ ...active, contact: replaced }, now)).toEqual({ kind: 'replaced', until: '2026-12-02T00:00:00Z' });
    expect(licenseNotice({ ...active, contact: replaced, limited: 'replaced' }, now)).toEqual({ kind: 'replacedClosed' });
    expect(licenseNotice({ ...state('grace', '2026-11-20T00:00:00Z'), limited: 'no_contact' }, now)).toEqual({ kind: 'contactClosed' });
  });
});

describe('editionKey', () => {
  it('names the edition a refusal asks for', () => {
    expect(editionKey('standard')).toBe('license.tier.standard');
    expect(editionKey(undefined)).toBe('license.tier.basic');
  });
});
