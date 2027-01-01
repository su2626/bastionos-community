// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, fetchAll, query, type Schemas } from './http';

export type Asset = Schemas['Asset'];
export type AssetCreate = Schemas['AssetCreate'];
export type AssetUpdate = Schemas['AssetUpdate'];
export type Account = Schemas['Account'];
export type AccountCreate = Schemas['AccountCreate'];
export type AccountSecret = Schemas['AccountSecret'];
export type Node = Schemas['Node'];
export type Platform = Schemas['Platform'];
export type InventorySummary = Schemas['InventorySummary'];
export type AuditEvent = Schemas['AuditEvent'];

export interface AssetFilter {
  q?: string;
  status?: 'active' | 'disabled';
  platform?: string;
  /** Assets in this node or below it; NO_NODE for those in none. */
  node_id?: string;
  /** Assets carrying every one of these tags. */
  tags?: string[];
  /** Assets of this zone (ADR-0040). */
  zone_id?: string;
  cursor?: string;
}

/** A query string with each tag as its own `tag` parameter. */
function withTags(qs: string, tags: string[] | undefined): string {
  if (!tags?.length) return qs;
  const extra = tags.map((t) => `tag=${encodeURIComponent(t)}`).join('&');
  return qs ? `${qs}&${extra}` : `?${extra}`;
}

/** Same rule as the server (AssetTag): lower case, trimmed, then checked. */
export function normalizeTag(t: string): string | null {
  const n = t.trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._:/=-]{0,63}$/.test(n) ? n : null;
}

export const MAX_TAGS = 20;

export function useAssetTags(org: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'tags'],
    queryFn: ({ signal }) => api<Schemas['AssetTagList']>('GET', `/orgs/${org}/asset-tags`, undefined, signal),
    enabled,
  });
}

export function usePlatforms() {
  return useQuery({
    queryKey: ['platforms'],
    queryFn: ({ signal }) => api<Schemas['PlatformList']>('GET', '/platforms', undefined, signal),
    staleTime: Infinity,
  });
}

export function useSummary(org: string) {
  return useQuery({
    queryKey: ['inventory', org, 'summary'],
    queryFn: ({ signal }) => api<InventorySummary>('GET', `/orgs/${org}/inventory/summary`, undefined, signal),
  });
}

export function useNodes(org: string) {
  return useQuery({
    queryKey: ['inventory', org, 'nodes'],
    // The whole tree: selectors and paths need every node.
    queryFn: ({ signal }) => fetchAll<Node>(`/orgs/${org}/nodes?limit=500`, signal),
  });
}

/** Full slash-separated paths of the nodes, by id. */
export function nodePaths(nodes: readonly Node[]): Map<string, string> {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const out = new Map<string, string>();
  const path = (n: Node, depth: number): string => {
    const known = out.get(n.id);
    if (known !== undefined) return known;
    const parent = n.parent_id ? byId.get(n.parent_id) : undefined;
    const p = parent && depth < 64 ? `${path(parent, depth + 1)}/${n.name}` : n.name;
    out.set(n.id, p);
    return p;
  };
  for (const n of nodes) path(n, 0);
  return out;
}

export function useAssets(org: string, f: AssetFilter, limit = 50) {
  return useQuery({
    queryKey: ['inventory', org, 'assets', f, limit],
    queryFn: ({ signal }) =>
      api<Schemas['AssetPage']>(
        'GET',
        `/orgs/${org}/assets${withTags(query({ q: f.q, status: f.status, platform: f.platform, node_id: f.node_id, zone_id: f.zone_id, cursor: f.cursor, limit }), f.tags)}`,
        undefined,
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

export function useAsset(org: string, id: string) {
  return useQuery({
    queryKey: ['inventory', org, 'asset', id],
    queryFn: ({ signal }) => api<Asset>('GET', `/orgs/${org}/assets/${id}`, undefined, signal),
  });
}

export function useAccounts(org: string, asset: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'accounts', asset],
    queryFn: ({ signal }) => fetchAll<Account>(`/orgs/${org}/assets/${asset}/accounts?limit=500`, signal),
    enabled: enabled && asset !== '',
  });
}

function useInvalidateInventory(org: string) {
  const qc = useQueryClient();
  return () => {
    // A deletion request says whether its asset is disabled (ADR-0165).
    void qc.invalidateQueries({ queryKey: ['asset-deletion-requests', org] });
    return qc.invalidateQueries({ queryKey: ['inventory', org] });
  };
}

export function useCreateAsset(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (body: AssetCreate) => api<Asset>('POST', `/orgs/${org}/assets`, body),
    onSuccess: invalidate,
  });
}

export function useUpdateAsset(org: string, id: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (body: AssetUpdate) => api<Asset>('PATCH', `/orgs/${org}/assets/${id}`, body),
    onSuccess: invalidate,
  });
}

/** What deleting an asset would take, and what stands in its way. */
export function useAssetDeletion(org: string, id: string) {
  return useQuery({
    queryKey: ['asset-deletion', org, id],
    queryFn: ({ signal }) => api<Schemas['AssetDeletion']>('GET', `/orgs/${org}/assets/${id}/deletion`, undefined, signal),
    staleTime: 0,
    gcTime: 0,
  });
}

export function useCreateNode(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (body: Schemas['NodeCreate']) => api<Node>('POST', `/orgs/${org}/nodes`, body),
    onSuccess: invalidate,
  });
}

export function useUpdateNode(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, ...body }: Schemas['NodeUpdate'] & { id: string }) => api<Node>('PATCH', `/orgs/${org}/nodes/${id}`, body),
    onSuccess: invalidate,
  });
}

/** Deletes an empty node that no policy names. */
export function useDeleteNode(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/nodes/${id}`),
    onSuccess: invalidate,
  });
}

/** The nil UUID: as a node_id or parent_id, "no node" or "top level". */
export const NO_NODE = '00000000-0000-0000-0000-000000000000';

/** An asset and the folder it goes to, NO_NODE for none. */
export interface Filing {
  id: string;
  node_id: string;
}

/**
 * Files assets in folders, a few at a time. One that fails does not stop the
 * others: the result says which are done and why the rest is not.
 */
export function useFileAssets(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: async (moves: readonly Filing[]) => {
      const queue = [...moves];
      const done = new Set<string>();
      let error: unknown = null;
      const worker = async () => {
        for (let m = queue.shift(); m; m = queue.shift()) {
          try {
            await api<Asset>('PATCH', `/orgs/${org}/assets/${m.id}`, { node_id: m.node_id });
            done.add(m.id);
          } catch (e) {
            error ??= e;
          }
        }
      };
      await Promise.all([worker(), worker(), worker(), worker()]);
      return { done, error };
    },
    onSettled: invalidate,
  });
}

/**
 * Creates an account on an asset, then stores its secret when one is given.
 * `made` hears of the account as soon as it exists, so that a retry after a
 * vault failure passes it as `existing` and only stores the secret.
 */
export function useNewAccount(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: async ({ asset, account, secret, existing, made }: { asset: string; account: AccountCreate; secret: AccountSecret | null; existing?: string | undefined; made?: (id: string) => void }) => {
      const id = existing ?? (await api<Account>('POST', `/orgs/${org}/assets/${asset}/accounts`, account)).id;
      made?.(id);
      if (secret) await api<undefined>('PUT', `/orgs/${org}/accounts/${id}/secret`, secret);
      return id;
    },
    gcTime: 0,
    onSettled: invalidate,
  });
}

export function useUpdateAccount(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, ...body }: Schemas['AccountUpdate'] & { id: string }) =>
      api<Account>('PATCH', `/orgs/${org}/accounts/${id}`, body),
    onSuccess: invalidate,
  });
}

/** Deletes an account nothing refers to, with its secret. */
export function useDeleteAccount(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/accounts/${id}`),
    onSuccess: invalidate,
  });
}

/**
 * Stores the secret of an account. The material is write-only: it is never
 * read back, and gcTime 0 drops the mutation (and the variables holding the
 * secret) from the cache as soon as the form using it unmounts.
 */
export function useSetSecret(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, ...body }: AccountSecret & { id: string }) =>
      api<undefined>('PUT', `/orgs/${org}/accounts/${id}/secret`, body),
    gcTime: 0,
    onSuccess: invalidate,
  });
}

/** Destroys the secret of an account in the vault. */
export function useDeleteSecret(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/accounts/${id}/secret`),
    onSuccess: invalidate,
  });
}

export type AccountTemplate = Schemas['AccountTemplate'];
export type OrgAccount = Schemas['OrgAccount'];

/** Reusable accounts (ADR-0028), by name. */
export function useTemplates(org: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'templates'],
    queryFn: ({ signal }) => api<Schemas['AccountTemplateList']>('GET', `/orgs/${org}/account-templates`, undefined, signal),
    enabled,
  });
}

export interface OrgAccountFilter {
  q?: string;
  node_id?: string;
  template_id?: string;
  cursor?: string;
}

/** One page of the organization's accounts, every asset together. */
export function useOrgAccounts(org: string, f: OrgAccountFilter, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'org-accounts', f],
    queryFn: ({ signal }) =>
      api<Schemas['OrgAccountPage']>('GET', `/orgs/${org}/accounts?${new URLSearchParams({ limit: '50', ...f }).toString()}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** As useNewAccount, for a reusable account and its shared secret. */
export function useNewTemplate(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: async ({ template, secret, existing, made }: { template: Schemas['AccountTemplateCreate']; secret: AccountSecret | null; existing?: string | undefined; made?: (id: string) => void }) => {
      const id = existing ?? (await api<AccountTemplate>('POST', `/orgs/${org}/account-templates`, template)).id;
      made?.(id);
      if (secret) await api<undefined>('PUT', `/orgs/${org}/account-templates/${id}/secret`, secret);
      return id;
    },
    gcTime: 0,
    onSettled: invalidate,
  });
}

export function useUpdateTemplate(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['AccountTemplateUpdate'] }) =>
      api<AccountTemplate>('PATCH', `/orgs/${org}/account-templates/${id}`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteTemplate(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/account-templates/${id}`),
    onSuccess: invalidate,
  });
}

/** Gives a reusable account to assets and to the assets under nodes. */
export function useApplyTemplate(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['AccountTemplateApply'] }) =>
      api<Schemas['AccountTemplateApplyResult']>('POST', `/orgs/${org}/account-templates/${id}/apply`, body),
    onSuccess: invalidate,
  });
}

/** As useSetSecret, for a reusable account: every follower gets the new secret. */
export function useSetTemplateSecret(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: ({ id, ...body }: AccountSecret & { id: string }) =>
      api<undefined>('PUT', `/orgs/${org}/account-templates/${id}/secret`, body),
    gcTime: 0,
    onSuccess: invalidate,
  });
}

export function useDeleteTemplateSecret(org: string) {
  const invalidate = useInvalidateInventory(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/account-templates/${id}/secret`),
    onSuccess: invalidate,
  });
}

export type AuditCategory = 'auth' | 'admin' | 'access' | 'session' | 'command' | 'transfer' | 'recording';
export const AUDIT_CATEGORIES: AuditCategory[] = ['auth', 'admin', 'access', 'session', 'command', 'transfer', 'recording'];

/** Server-side filters of the audit trail; every field is optional. */
export interface AuditFilter {
  category?: AuditCategory | undefined;
  outcome?: 'success' | 'failure' | undefined;
  actor?: string | undefined;
  /** Inclusive lower bound, RFC 3339. */
  from?: string | undefined;
  /** Exclusive upper bound, RFC 3339. */
  until?: string | undefined;
}

export function useAuditEvents(org: string, limit: number, cursor?: string, enabled = true, filter: AuditFilter = {}) {
  return useQuery({
    queryKey: ['audit', org, limit, cursor, filter],
    queryFn: ({ signal }) =>
      api<Schemas['AuditEventPage']>('GET', `/orgs/${org}/audit-events${query({ limit, cursor, ...filter })}`, undefined, signal),
    enabled,
    placeholderData: keepPreviousData,
  });
}

type PushStatus = NonNullable<Schemas['AccountTemplateApplyResult']['items'][number]['push']>['status'];

/** The pushes of an application (ADR-0154): queued, and why the others were not. */
export function pushCounts(items: Schemas['AccountTemplateApplyResult']['items']): { queued: number; failed: number; reasons: Exclude<PushStatus, 'queued'>[] } {
  let queued = 0;
  let failed = 0;
  const reasons = new Set<Exclude<PushStatus, 'queued'>>();
  for (const it of items) {
    const st = it.push?.status;
    if (st === undefined) continue;
    if (st === 'queued') queued++;
    else {
      failed++;
      reasons.add(st);
    }
  }
  return { queued, failed, reasons: [...reasons] };
}
