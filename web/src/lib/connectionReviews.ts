// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Connections an access policy asks a reviewer to confirm (ADR-0138): the
 * user waits before an asset, so the lists follow closely.
 */

export type ConnectionReview = Schemas['ConnectionReview'];
export type ConnectionView = 'to_review' | 'mine' | 'all';

const PAGE = 50;

/** Confirmations of one view, newest first, 50 at a time. */
export function useConnectionReviews(org: string, view: ConnectionView, status: Schemas['CommandReviewStatus'] | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['connection-reviews', org, view, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['ConnectionReviewPage']>('GET', `/orgs/${org}/connection-reviews${query({ view, status, limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    refetchInterval: view === 'to_review' ? 5_000 : 30_000,
  });
}

/** One confirmation, read again every 3 s while it is pending. */
export function useConnectionReview(org: string, id: string) {
  return useQuery({
    queryKey: ['connection-review', org, id],
    queryFn: ({ signal }) => api<ConnectionReview>('GET', `/orgs/${org}/connection-reviews/${id}`, undefined, signal),
    refetchInterval: (q) => (q.state.data && q.state.data.status !== 'pending' ? false : 3_000),
  });
}

/** Approves or denies a confirmation; its answer refreshes the lists. */
export function useDecideConnection(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, approve, comment }: { id: string; approve: boolean; comment: string }) =>
      api<ConnectionReview>('POST', `/orgs/${org}/connection-reviews/${id}/${approve ? 'approve' : 'deny'}`, comment ? { comment } : {}),
    onSettled: () => qc.invalidateQueries({ queryKey: ['connection-reviews', org] }),
  });
}
