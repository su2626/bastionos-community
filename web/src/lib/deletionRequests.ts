// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';
import { useDateFormat, useT } from './i18n';

/*
 * Asset deletion requests (ADR-0165): whoever sees an asset asks, somebody
 * else approves, and the approval deletes it.
 */

export type DeletionRequest = Schemas['AssetDeletionRequest'];
export type DeletionStatus = Schemas['AssetDeletionRequestStatus'];
export type DeletionView = 'to_review' | 'mine' | 'all';
export type PendingDeletion = Schemas['PendingAssetDeletion'];

export const DELETION_STATUSES: readonly DeletionStatus[] = ['pending', 'approved', 'denied', 'cancelled'];

const PAGE = 50;

/** Requests of one view, newest first, 50 at a time. */
export function useDeletionRequests(org: string, view: DeletionView, status: DeletionStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['asset-deletion-requests', org, view, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['AssetDeletionRequestPage']>('GET', `/orgs/${org}/asset-deletion-requests${query({ view, status, limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    refetchInterval: 30_000,
  });
}

/**
 * Reads again what shows requests. gone is an asset just deleted: its own
 * page is still there, and asking for it again would show an error before
 * the page is left.
 */
function useRefresh(org: string) {
  const qc = useQueryClient();
  return (gone?: string) => {
    void qc.invalidateQueries({ queryKey: ['asset-deletion-requests', org] });
    void qc.invalidateQueries({ queryKey: ['my-access', org] });
    void qc.invalidateQueries({ queryKey: ['inventory', org], predicate: (q) => gone === undefined || !q.queryKey.includes(gone) });
  };
}

/** Asks for the deletion of an asset, with its history or not. */
export function useRequestDeletion(org: string) {
  const refresh = useRefresh(org);
  return useMutation({
    mutationFn: ({ asset, reason, erase }: { asset: string; reason: string; erase: boolean }) =>
      api<DeletionRequest>('POST', `/orgs/${org}/assets/${asset}/deletion-requests`, { reason, history: erase ? 'erase' : 'keep' }),
    // Refused too: somebody else may have asked meanwhile.
    onSettled: () => { refresh(); },
  });
}

/** Approves (which deletes the asset), refuses or withdraws a request. */
export function useDecideDeletion(org: string) {
  const refresh = useRefresh(org);
  return useMutation({
    mutationFn: ({ id, action, comment }: { id: string; action: 'approve' | 'deny' | 'cancel'; comment?: string }) =>
      api<DeletionRequest>('POST', `/orgs/${org}/asset-deletion-requests/${id}/${action}`, action === 'cancel' ? undefined : comment ? { comment } : {}),
    onSuccess: (r, { action }) => { refresh(action === 'approve' ? r.asset_id : undefined); },
    onError: () => { refresh(); },
  });
}

/** Tells who asked for the deletion of an asset, and when. */
export function usePendingText(): (p: PendingDeletion) => string {
  const t = useT();
  const fmt = useDateFormat();
  return (p) => {
    const at = fmt.dateTime(p.requested_at);
    if (p.mine) return t('assets.del.pendingMine', { at });
    return p.requested_by_username ? t('assets.del.pendingBy', { user: p.requested_by_username, at }) : t('assets.del.pendingOther', { at });
  };
}
