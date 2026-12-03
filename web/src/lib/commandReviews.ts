// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Commands held for a review (ADR-0076): a review command policy holds the
 * SSH commands it matches until one of its reviewers approves them. The
 * user waits at their terminal, so the list of what to review follows
 * closely.
 */

export type CommandReview = Schemas['CommandReview'];
export type CommandReviewStatus = Schemas['CommandReviewStatus'];
export type ReviewView = 'to_review' | 'mine' | 'all';

export const REVIEW_STATUSES: readonly CommandReviewStatus[] = ['pending', 'approved', 'denied', 'expired'];

const PAGE = 50;

/** Reviews of one view, newest first, 50 at a time. */
export function useCommandReviews(org: string, view: ReviewView, status: CommandReviewStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['command-reviews', org, view, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['CommandReviewPage']>('GET', `/orgs/${org}/command-reviews${query({ view, status, limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    // Someone is waiting at a terminal: new commands show within seconds.
    refetchInterval: view === 'to_review' ? 5_000 : 30_000,
  });
}

/** Approves or denies a review; its answer refreshes the lists. */
export function useDecideReview(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, approve, comment }: { id: string; approve: boolean; comment: string }) =>
      api<CommandReview>('POST', `/orgs/${org}/command-reviews/${id}/${approve ? 'approve' : 'deny'}`, comment ? { comment } : {}),
    onSettled: () => qc.invalidateQueries({ queryKey: ['command-reviews', org] }),
  });
}
