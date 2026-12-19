// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api, ApiError, query, type Schemas } from './http';

export type Command = Schemas['Command'];

/** What the channels of a connection ran, as the gateway observed it (EP-SSH-06). */
export function useCommands(org: string, connection: string, cursor?: string, limit = 100) {
  return useQuery({
    queryKey: ['commands', org, connection, cursor, limit],
    queryFn: ({ signal }) =>
      api<Schemas['CommandPage']>(
        'GET',
        `/orgs/${org}/connections/${connection}/commands${query({ cursor, limit })}`,
        undefined,
        signal,
      ),
    enabled: org !== '' && connection !== '',
    placeholderData: keepPreviousData,
  });
}

export type CommandRecord = Schemas['CommandRecord'];
export type CommandDecision = 'accepted' | 'denied' | 'alert';

/** What narrows the command history; empty values do not. */
export interface CommandHistoryFilter {
  q: string;
  user: string;
  asset: string;
  account: string;
  protocol: string;
  decision: CommandDecision | '';
  /** The commands of one broadcast of the web terminal (ADR-0148). */
  broadcast?: string | undefined;
  /** RFC 3339 bounds of the start time. */
  from?: string | undefined;
  until?: string | undefined;
  order: 'desc' | 'asc';
}

function historyQuery(f: CommandHistoryFilter, page: { cursor?: string | undefined; limit?: number } = {}) {
  return query({
    q: f.q,
    user: f.user,
    asset: f.asset,
    account: f.account,
    protocol: f.protocol,
    decision: f.decision,
    broadcast: f.broadcast,
    from: f.from,
    until: f.until,
    order: f.order === 'asc' ? 'asc' : undefined,
    ...page,
  });
}

/** One page of the organization's command history (EP-AUD-02). */
export function useCommandHistory(org: string, f: CommandHistoryFilter, cursor: string | undefined, limit: number) {
  return useQuery({
    queryKey: ['command-history', org, f, cursor, limit],
    queryFn: ({ signal }) =>
      api<Schemas['CommandRecordPage']>('GET', `/orgs/${org}/commands${historyQuery(f, { cursor, limit })}`, undefined, signal),
    enabled: org !== '',
    placeholderData: keepPreviousData,
  });
}

/** How a command was decided: a policy refused it, flagged it, or it simply ran. */
export function decisionOf(c: { policy?: { action: string } | undefined; review_status?: string | undefined }): CommandDecision {
  const a = c.policy?.action;
  // A held command ran only once a reviewer approved it (ADR-0076).
  if (a === 'deny' || (a === 'review' && c.review_status !== 'approved')) return 'denied';
  return a === 'alert' ? 'alert' : 'accepted';
}

/**
 * Downloads the history narrowed by f as CSV. The server audits the export
 * and names the file; truncated says that it stopped at its row limit.
 */
export async function exportCommandHistory(org: string, f: CommandHistoryFilter): Promise<{ truncated: boolean }> {
  const res = await fetch(`/api/v1/orgs/${org}/commands/export${historyQuery(f)}`, {
    headers: { Accept: 'text/csv, application/problem+json' },
    credentials: 'same-origin',
  });
  if (!res.ok) {
    const p = (await res.json().catch(() => undefined)) as { code?: string; title?: string; detail?: string } | undefined;
    throw new ApiError(res.status, p?.code ?? `HTTP_${String(res.status)}`, p?.title ?? `HTTP ${String(res.status)}`, p?.detail);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'bastionos-commands.csv';
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return { truncated: res.headers.get('Bastionos-Export-Truncated') === 'true' };
}
