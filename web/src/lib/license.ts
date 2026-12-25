// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import type { Key } from './messages';

// The installation's license (EP-LIC-02, ADR-0013). It only entitles
// premium modules: the core never depends on it.

export type LicenseState = Schemas['LicenseState'];

/** Largest license or registry file the control plane accepts. */
export const MAX_LICENSE_BYTES = 65536;

export function useLicense(enabled = true) {
  return useQuery({
    queryKey: ['license'],
    queryFn: ({ signal }) => api<LicenseState>('GET', '/system/license', undefined, signal),
    enabled,
  });
}

/** Days before the end of a license from which administrators are warned. */
export const WARN_DAYS = 30;

export type LicenseNotice =
  | { kind: 'ending'; until: string }
  | { kind: 'grace'; until: string }
  | { kind: 'ended' }
  | { kind: 'revoked' }
  | { kind: 'noContact'; until: string }
  | { kind: 'contactClosed' }
  | { kind: 'replaced'; until: string }
  | { kind: 'replacedClosed' };

/**
 * What the administrators' banner says about the license (ADR-0098): its
 * end within WARN_DAYS days, the grace period, or the Enterprise functions
 * stopped; a revoked license, and a connected one the Control Center has not
 * answered for two days or more, or that a newer one replaces (ADR-0162). Nothing without a license
 * (Community) or far from its end.
 */
export function licenseNotice(st: LicenseState | undefined, now: Date): LicenseNotice | undefined {
  if (st?.status === 'invalid' && st.reason === 'revoked') return { kind: 'revoked' };
  const lic = st?.license;
  if (!st || !lic) return undefined;
  const running = st.status === 'grace' || st.status === 'active';
  if (running && st.limited === 'replaced') return { kind: 'replacedClosed' };
  if (running && st.contact?.replaced_at && st.contact.closes_at && !st.limited) return { kind: 'replaced', until: st.contact.closes_at };
  if (st.status === 'grace' && st.limited === 'no_contact') return { kind: 'contactClosed' };
  if (st.status === 'grace') return { kind: 'grace', until: lic.grace_until };
  if (st.status === 'expired') return { kind: 'ended' };
  if (st.status !== 'active') return undefined;
  if (st.limited === 'no_contact') return { kind: 'contactClosed' };
  if (st.contact?.overdue && st.contact.closes_at) return { kind: 'noContact', until: st.contact.closes_at };
  const left = new Date(lic.not_after).getTime() - now.getTime();
  return left <= WARN_DAYS * 86_400_000 ? { kind: 'ending', until: lic.not_after } : undefined;
}

export function useImportLicense() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (body: { license: string; registry?: string }) => api<LicenseState>('PUT', '/system/license', body),
    onSuccess: (st) => {
      client.setQueryData(['license'], st);
    },
  });
}

export function useRemoveLicense() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => api<LicenseState>('DELETE', '/system/license'),
    onSuccess: (st) => {
      client.setQueryData(['license'], st);
    },
  });
}

const REASONS: Record<string, Key> = {
  malformed: 'license.reason.malformed',
  bad_signature: 'license.reason.badSignature',
  untrusted_root: 'license.reason.untrustedRoot',
  registry_rollback: 'license.reason.rollback',
  unknown_key: 'license.reason.unknownKey',
  key_window: 'license.reason.keyWindow',
  revoked: 'license.reason.revoked',
  invalid_payload: 'license.reason.invalidPayload',
  expired: 'license.reason.expired',
  instance_mismatch: 'license.reason.instance',
  no_registry: 'license.reason.noRegistry',
  invalid_registry: 'license.reason.invalidRegistry',
  issued_in_future: 'license.reason.issuedInFuture',
  extension_mismatch: 'license.reason.extension',
  replaced: 'license.reason.replaced',
};

/** Message of a refusal or invalidity reason. */
export function reasonKey(reason: string | undefined): Key {
  return (reason && REASONS[reason]) || 'license.reason.unknown';
}

const LIMITS: Record<string, Key> = {
  no_license: 'license.limited.none',
  invalid: 'license.limited.invalid',
  not_yet_valid: 'license.limited.notYetValid',
  expired: 'license.limited.expired',
  seat_overage: 'license.limited.seats',
  clock_rollback: 'license.limited.clock',
  no_contact: 'license.limited.contact',
  replaced: 'license.limited.replaced',
};

/** Why premium modules are refused, as a sentence. */
export function limitKey(limited: string): Key {
  return LIMITS[limited] ?? 'license.limited.none';
}

const TIERS: Record<string, Key> = {
  basic: 'license.tier.basic',
  standard: 'license.tier.standard',
  ultimate: 'license.tier.ultimate',
};

/** The label of the edition an EDITION_REQUIRED refusal names. */
export function editionKey(edition: string | undefined): Key {
  return (edition && TIERS[edition]) || 'license.tier.basic';
}
