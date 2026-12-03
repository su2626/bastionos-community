// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import type { AuditEvent } from './inventory';

/** Short label and tone of an audit event, from its schema and change data. */
export function describeEvent(ev: AuditEvent): { tag: string; tone: string; text: string } {
  const e = ev.envelope;
  const data = (e.data ?? {}) as Record<string, unknown>;
  const resource = typeof data.resource === 'string' ? data.resource : '';
  const action = typeof data.action === 'string' ? data.action : '';
  const actor = e.actor.display ?? e.actor.type;
  const kind = e.schema.replace(/^bastionos\.audit\./, '').replace(/\/v\d+$/, '');
  const tone = e.outcome === 'failure' ? 'st-red' : action === 'delete' ? 'st-amb' : 'st-off';
  const parts = kind.split('.');
  const tag = action || (parts[0] === 'auth' ? parts[1] : parts.at(-1)) || kind;
  return { tag, tone, text: [actor, resource || kind].filter(Boolean).join(' · ') };
}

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
