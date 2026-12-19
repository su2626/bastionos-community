// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef } from 'react';
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useModules } from './accessRequests';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Infrastructure Discovery: premium module served behind the core API
 * (ADR-0075, ADR-0078). Sources are NetBox, Proxmox VE or vCenter
 * inventories, address ranges the module scans (premium ADR-0014), or
 * AWS, Azure and Google Cloud accounts (premium ADR-0007); what they list are items, imported as assets by an
 * administrator, or automatically as the source's owner. The page shows
 * only when the installation reaches the module; once the license no
 * longer entitles it, everything stays readable and sources can still be
 * deleted.
 */

export type ModuleState = Schemas['ModuleState'];
export type DiscoverySource = Schemas['DiscoverySource'];
export type DiscoverySourceInput = Schemas['DiscoverySourceInput'];
export type DiscoverySourceKind = Schemas['DiscoverySourceKind'];
export type DiscoveryItem = Schemas['DiscoveryItem'];
export type DiscoveryItemState = Schemas['DiscoveryItemState'];
export type DiscoverySync = Schemas['DiscoverySync'];
export type DiscoveryImportResult = Schemas['DiscoveryImportResult'];

export const SOURCE_KINDS: readonly DiscoverySourceKind[] = ['netbox', 'proxmox', 'vcenter', 'network', 'aws', 'azure', 'gcp'];

/** Kinds whose source has a user name: vCenter's user, AWS's access key ID, Azure's TENANT/CLIENT-ID. */
export const KINDS_WITH_USER: readonly DiscoverySourceKind[] = ['vcenter', 'aws', 'azure'];

/** Where each kind's URL points, as a placeholder. */
export const URL_EXAMPLE: Record<DiscoverySourceKind, string> = {
  netbox: 'https://netbox.example.com',
  proxmox: 'https://pve.example.com:8006',
  vcenter: 'https://vcenter.example.com',
  aws: 'https://ec2.eu-west-3.amazonaws.com',
  azure: 'https://management.azure.com/subscriptions/…',
  gcp: 'https://compute.googleapis.com/compute/v1/projects/…',
  network: '',
};
export const ITEM_STATES: readonly DiscoveryItemState[] = ['new', 'changed', 'imported', 'missing', 'ignored'];
export const NO_ID = '00000000-0000-0000-0000-000000000000';

const PAGE = 100;

/**
 * Infrastructure Discovery's state for the current organization: absent
 * while unknown, or when the installation does not reach the module.
 */
export function useDiscovery(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'infrastructure-discovery');
  return m?.configured ? m : undefined;
}

/**
 * The sources, by name. A running sync is followed without a reload, and
 * the items are read again once it ends: what it found shows at once.
 */
export function useSources(org: string, enabled = true) {
  const qc = useQueryClient();
  const q = useInfiniteQuery({
    queryKey: ['discovery', org, 'sources'],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['DiscoverySourcePage']>('GET', `/orgs/${org}/discovery-sources${query({ limit: 50, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: enabled && org !== '',
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.items.some((s) => s.last_sync?.status === 'running')) ? 3_000 : 30_000),
  });
  // The last sync of each source, as last seen: a change (one ended, or a
  // scheduled one ran) means the items moved.
  const seen = useRef('');
  const syncs = (q.data?.pages ?? []).flatMap((p) => p.items.map((s) => `${s.id}:${s.last_sync?.id ?? ''}:${s.last_sync?.status ?? ''}`)).join(',');
  useEffect(() => {
    if (seen.current !== '' && seen.current !== syncs) void qc.invalidateQueries({ queryKey: ['discovery', org, 'items'] });
    seen.current = syncs;
  }, [qc, org, syncs]);
  return q;
}

export interface ItemFilter {
  source: string;
  state: DiscoveryItemState | '';
  q: string;
}

/** What the sources found, by name, filtered on the server. */
export function useItems(org: string, f: ItemFilter, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['discovery', org, 'items', f.source, f.state, f.q],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['DiscoveryItemPage']>(
        'GET',
        `/orgs/${org}/discovery-items${query({ source_id: f.source, state: f.state, q: f.q, limit: PAGE, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

/** The syncs, newest first, of one source or all. */
export function useSyncs(org: string, source: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['discovery', org, 'syncs', source],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['DiscoverySyncPage']>('GET', `/orgs/${org}/discovery-syncs${query({ source_id: source, limit: 20, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: enabled && org !== '',
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.items.some((y) => y.status === 'running')) ? 3_000 : 30_000),
  });
}

/** Saves, reads and deletes sources; imports and ignores items. Each answer refreshes the lists. */
export function useDiscoveryActions(org: string) {
  const qc = useQueryClient();
  const onSuccess = () => qc.invalidateQueries({ queryKey: ['discovery', org] });
  return {
    save: useMutation({
      mutationFn: ({ id, body }: { id?: string; body: DiscoverySourceInput }) =>
        id
          ? api<DiscoverySource>('PUT', `/orgs/${org}/discovery-sources/${id}`, body)
          : api<DiscoverySource>('POST', `/orgs/${org}/discovery-sources`, body),
      onSuccess,
    }),
    sync: useMutation({
      mutationFn: (id: string) => api<DiscoverySync>('POST', `/orgs/${org}/discovery-sources/${id}/sync`),
      onSuccess,
    }),
    remove: useMutation({
      mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/discovery-sources/${id}`),
      onSuccess,
    }),
    /**
     * Imports items named, or every pending item of a source, 200 at a
     * time until none remain; the counts add up across the calls.
     */
    importItems: useMutation({
      mutationFn: async (what: { ids: string[] } | { source: string }) => {
        const total = { created: 0, refreshed: 0, failed: 0 };
        const add = (r: DiscoveryImportResult) => {
          for (const x of r.results) {
            if (x.outcome === 'created') total.created++;
            else if (x.outcome === 'refreshed') total.refreshed++;
            else if (x.outcome === 'failed') total.failed++;
          }
        };
        if ('ids' in what) {
          for (let i = 0; i < what.ids.length; i += 200) {
            add(await api<DiscoveryImportResult>('POST', `/orgs/${org}/discovery-items/import`, { item_ids: what.ids.slice(i, i + 200) }));
          }
          return total;
        }
        // Each call takes the next pending items; failed ones stay
        // pending, so the loop stops when a call imports nothing more.
        for (let round = 0; round < 100; round++) {
          const r = await api<DiscoveryImportResult>('POST', `/orgs/${org}/discovery-items/import`, { source_id: what.source });
          add(r);
          if (r.remaining <= 0 || r.results.every((x) => x.outcome === 'failed' || x.outcome === 'unchanged')) break;
        }
        return total;
      },
      onSettled: onSuccess,
    }),
    /** Ignores or restores the items named, 200 at a time. */
    ignore: useMutation({
      mutationFn: async ({ ids, ignored }: { ids: string[]; ignored: boolean }) => {
        let changed = 0;
        for (let i = 0; i < ids.length; i += 200) {
          changed += (await api<{ changed: number }>('POST', `/orgs/${org}/discovery-items/ignore`, { item_ids: ids.slice(i, i + 200), ignored })).changed;
        }
        return { changed };
      },
      onSettled: onSuccess,
    }),
  };
}

/*
 * Account discovery (ADR-0140): jobs scan the local accounts of Linux
 * and Unix assets through their SSH accounts; what they find is compared
 * with the accounts BastionOS manages.
 */
export type AccountJob = Schemas['AccountDiscoveryJob'];
export type AccountJobInput = Schemas['AccountDiscoveryJobInput'];
export type AccountRun = Schemas['AccountDiscoveryRun'];
export type AccountHost = Schemas['AccountDiscoveryHost'];
export type FoundAccount = Schemas['DiscoveredAccount'];
export type FoundState = 'unmanaged' | 'managed' | 'ignored' | 'missing';
export const FOUND_STATES: readonly FoundState[] = ['unmanaged', 'managed', 'ignored', 'missing'];

const running = (runs: readonly (AccountRun | undefined)[]) => runs.some((r) => r?.status === 'running');

/** The jobs, by name, followed while one runs; the hosts and accounts are read again once it ends. */
export function useAccountJobs(org: string, enabled = true) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['discovery', org, 'account-jobs'],
    queryFn: ({ signal }) => api<Schemas['AccountDiscoveryJobList']>('GET', `/orgs/${org}/account-discovery-jobs`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: (q) => (running(q.state.data?.items.map((j) => j.last_run) ?? []) ? 3_000 : 30_000),
  });
  const seen = useRef('');
  const runs = (q.data?.items ?? []).map((j) => `${j.id}:${j.last_run?.id ?? ''}:${j.last_run?.status ?? ''}`).join(',');
  useEffect(() => {
    if (seen.current !== '' && seen.current !== runs) {
      void qc.invalidateQueries({ queryKey: ['discovery', org, 'account-hosts'] });
      void qc.invalidateQueries({ queryKey: ['discovery', org, 'found-accounts'] });
      void qc.invalidateQueries({ queryKey: ['discovery', org, 'account-runs'] });
    }
    seen.current = runs;
  }, [qc, org, runs]);
  return q;
}

/** The runs, newest first. */
export function useAccountRuns(org: string, enabled = true) {
  return useQuery({
    queryKey: ['discovery', org, 'account-runs'],
    queryFn: ({ signal }) => api<Schemas['AccountDiscoveryRunList']>('GET', `/orgs/${org}/account-discovery-runs${query({ limit: 20 })}`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: (q) => (running(q.state.data?.items ?? []) ? 3_000 : 30_000),
  });
}

/** The hosts scanned, with what they hold. */
export function useAccountHosts(org: string, enabled = true) {
  return useQuery({
    queryKey: ['discovery', org, 'account-hosts'],
    queryFn: ({ signal }) => api<Schemas['AccountDiscoveryHostList']>('GET', `/orgs/${org}/account-discovery-hosts${query({ limit: 500 })}`, undefined, signal),
    enabled: enabled && org !== '',
  });
}

export interface FoundFilter {
  asset: string;
  state: FoundState | '';
  privileged: boolean;
  q: string;
}

/** The accounts found, filtered on the server. */
export function useFoundAccounts(org: string, f: FoundFilter, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['discovery', org, 'found-accounts', f.asset, f.state, f.privileged, f.q],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['DiscoveredAccountPage']>(
        'GET',
        `/orgs/${org}/discovered-accounts${query({ asset_id: f.asset, state: f.state, privileged: f.privileged ? 'true' : '', q: f.q, limit: PAGE, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

/** Saves, runs and deletes jobs; ignores accounts found. */
export function useAccountActions(org: string) {
  const qc = useQueryClient();
  const onSuccess = () => qc.invalidateQueries({ queryKey: ['discovery', org] });
  return {
    save: useMutation({
      mutationFn: ({ id, body }: { id?: string; body: AccountJobInput }) =>
        id
          ? api<AccountJob>('PUT', `/orgs/${org}/account-discovery-jobs/${id}`, body)
          : api<AccountJob>('POST', `/orgs/${org}/account-discovery-jobs`, body),
      onSuccess,
    }),
    run: useMutation({
      mutationFn: (id: string) => api<AccountRun>('POST', `/orgs/${org}/account-discovery-jobs/${id}/run`),
      onSuccess,
    }),
    remove: useMutation({
      mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/account-discovery-jobs/${id}`),
      onSuccess,
    }),
    ignore: useMutation({
      mutationFn: async ({ ids, ignored }: { ids: string[]; ignored: boolean }) => {
        let changed = 0;
        for (let i = 0; i < ids.length; i += 500) {
          changed += (await api<{ changed: number }>('POST', `/orgs/${org}/discovered-accounts/ignore`, { ids: ids.slice(i, i + 500), ignored })).changed;
        }
        return { changed };
      },
      onSettled: onSuccess,
    }),
  };
}
