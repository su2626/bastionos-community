// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Integrity (ADR-0054): the chain is walked on request and its signed
 * checkpoints checked against the audit signing key, whose public keys can
 * be downloaded for `controlplane audit verify --keys`.
 */
export type AuditIntegrity = Schemas['AuditIntegrity'];

export function useAuditIntegrity(orgId: string) {
  return useMutation({ mutationFn: () => api<AuditIntegrity>('GET', `/orgs/${orgId}/audit-integrity`) });
}

/** The public keys as the JSON object `{"<version>": "<base64>"}` the command reads. */
export async function checkpointKeysFile(): Promise<string> {
  const res = await api<Schemas['AuditCheckpointKeys']>('GET', '/audit-checkpoint-keys');
  return `${JSON.stringify(Object.fromEntries(res.items.map((k) => [String(k.version), k.public_key])), null, 2)}\n`;
}

/*
 * The audit dashboard's figures (GET /audit-summary): per day in the
 * browser's time zone, with their totals and the most active members.
 */
export type AuditSummary = Schemas['AuditSummary'];

export function useAuditSummary(org: string, days: number, enabled = true) {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return useQuery({
    queryKey: ['audit-summary', org, days, tz],
    queryFn: ({ signal }) => api<AuditSummary>('GET', `/orgs/${org}/audit-summary?days=${String(days)}&tz=${encodeURIComponent(tz)}`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: 60_000,
    placeholderData: keepPreviousData,
  });
}
