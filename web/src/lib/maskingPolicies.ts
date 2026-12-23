// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

export type MaskingPolicy = Schemas['MaskingPolicy'];
export type MaskingPolicyInput = Schemas['MaskingPolicyInput'];
export type MaskingMethod = Schemas['MaskingMethod'];

export const MASKING_METHODS: readonly MaskingMethod[] = ['partial', 'email', 'redact', 'hash'];
/** The protocols whose results the SQL workbench masks (MariaDB and ClickHouse go through mysql). */
export const MASKING_PROTOCOLS = ['postgresql', 'mysql', 'sqlserver', 'oracle'] as const;
export type MaskingProtocol = (typeof MASKING_PROTOCOLS)[number];

/** The masking policies whose name contains q, in the order they are tried. One page of 200. */
export function useMaskingPolicies(org: string, q: string) {
  return useQuery({
    queryKey: ['masking-policies', org, q],
    queryFn: ({ signal }) =>
      api<Schemas['MaskingPolicyPage']>('GET', `/orgs/${org}/masking-policies?limit=200${q ? `&q=${encodeURIComponent(q)}` : ''}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: org !== '',
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['masking-policies', org] });
}

export function useSaveMaskingPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: MaskingPolicyInput }) =>
      id
        ? api<MaskingPolicy>('PUT', `/orgs/${org}/masking-policies/${id}`, body)
        : api<MaskingPolicy>('POST', `/orgs/${org}/masking-policies`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteMaskingPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/masking-policies/${id}`),
    onSuccess: invalidate,
  });
}

/** Column patterns, one per line or separated by commas; empty ones dropped. */
export function splitColumns(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((l) => l.trim())
    .filter((l) => l !== '');
}

const REDACTED = '******';

/**
 * What the gateway shows of value (package datamask): the preview of the
 * editor. Hash is shown as a placeholder, its digest being the gateway's.
 */
export function maskPreview(method: MaskingMethod, value: string, keepStart: number, keepEnd: number, maskText = REDACTED): string {
  const chars = Array.from(value); // code points, as the gateway counts runes
  const redacted = maskText || REDACTED;
  const fill = Array.from(redacted)[0] ?? '*';
  switch (method) {
    case 'partial': {
      const n = chars.length;
      if (n < 3) return redacted;
      const limit = Math.floor(n / 3);
      const s = Math.min(keepStart, limit);
      const e = Math.min(keepEnd, limit);
      return chars.slice(0, s).join('') + fill.repeat(n - s - e) + (e > 0 ? chars.slice(n - e).join('') : '');
    }
    case 'email': {
      const at = value.indexOf('@');
      const local = value.slice(0, at);
      const domain = value.slice(at + 1);
      if (at <= 0 || domain === '' || domain.includes('@')) return redacted;
      return `${Array.from(local)[0] ?? ''}${fill.repeat(3)}@${domain}`;
    }
    case 'hash':
      return '3f9a…(16)';
    default:
      return redacted;
  }
}
