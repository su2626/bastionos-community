// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ApiError, api, query, type Schemas } from './http';
import type { AssetFilter } from './inventory';

/*
 * Assets in CSV (ADR-0131), in every edition: the export and the import
 * share one format (name, address, platform, protocols, node, zone, tags,
 * description, status), so a file exported, edited in a spreadsheet and
 * imported changes what was edited. No account and no secret travel in it.
 */

export type AssetCSVImport = Schemas['AssetCSVImport'];
export type AssetCSVImportResult = Schemas['AssetCSVImportResult'];
export type AssetCSVRow = AssetCSVImportResult['rows'][number];

/** The header of the import's model file. */
export const ASSET_CSV_HEADER = 'name,address,platform,protocols,node,zone,tags,description,status';

/** A model file: the header and two examples. */
export const ASSET_CSV_MODEL =
  `${ASSET_CSV_HEADER}\r\n` +
  'web-01,10.0.0.11,linux,ssh:22,Production/Web,,prod web,Front web server,active\r\n' +
  'dc-01,10.0.0.5,windows,rdp:3389,Production/AD,,prod ad,Domain controller,active\r\n';

/** The largest file the import reads (the API's body limit, with room for the JSON around it). */
export const MAX_CSV_BYTES = 1_000_000;

/** Downloads the assets the filter keeps (without its page) as CSV; the server audits the export and names the file. */
export async function exportAssetsCSV(org: string, f: AssetFilter): Promise<void> {
  let qs = query({
    q: f.q,
    status: f.status,
    platform: f.platform,
    node_id: f.node_id,
    zone_id: f.zone_id,
  });
  for (const t of f.tags ?? []) qs += `${qs ? '&' : '?'}tag=${encodeURIComponent(t)}`;
  const res = await fetch(`/api/v1/orgs/${org}/asset-csv${qs}`, {
    headers: { Accept: 'text/csv, application/problem+json' },
    credentials: 'same-origin',
  });
  if (!res.ok) {
    const p = (await res.json().catch(() => undefined)) as { code?: string; title?: string; detail?: string } | undefined;
    throw new ApiError(res.status, p?.code ?? `HTTP_${String(res.status)}`, p?.title ?? `HTTP ${String(res.status)}`, p?.detail);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'bastionos-assets.csv';
  if (typeof URL.createObjectURL !== 'function') return;
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** Reads a CSV (dry_run) or imports it; an import refreshes the inventory. */
export function useImportAssetsCSV(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AssetCSVImport) => api<AssetCSVImportResult>('POST', `/orgs/${org}/asset-csv`, body),
    onSuccess: (_r, body) => {
      if (!body.dry_run) void qc.invalidateQueries({ queryKey: ['inventory', org] });
    },
  });
}

/** Counts the rows of a result by action. */
export function countActions(rows: readonly AssetCSVRow[]): Record<AssetCSVRow['action'], number> {
  const c = { create: 0, update: 0, unchanged: 0, skip: 0, fail: 0 };
  for (const r of rows) c[r.action]++;
  return c;
}
