// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { useAccessWorkflow } from './accessRequests';
import { useCompliance, useMyReviews } from './compliance';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * What waits on the caller, counted for the menu: commands held at a
 * terminal, connections to an asset or to BastionOS to confirm, asset
 * deletions to approve, access requests to approve and access reviews with decisions left. Each count
 * reads one page of 50 under the key of its own list, so a decision taken
 * anywhere refreshes it; past 50 the menu shows 50+.
 */

const PAGE = 50;

interface Page {
  items: unknown[];
  next_cursor?: string;
}

function useWaiting<T extends Page>(key: unknown[], path: string, enabled: boolean) {
  return useQuery({
    queryKey: [...key, 'count'],
    queryFn: ({ signal }) => api<T>('GET', path, undefined, signal),
    enabled,
    // The menu is on every page: a slower pace than the lists themselves.
    refetchInterval: 20_000,
    retry: false,
  });
}

export interface ApprovalCount {
  n: number;
  more: boolean;
}

export function useApprovalCount(): ApprovalCount {
  const { org } = useSession();
  const id = org?.id ?? '';
  const workflow = useAccessWorkflow() !== undefined;
  const recert = useCompliance() !== undefined;
  const lists = [
    useWaiting<Schemas['CommandReviewPage']>(['command-reviews', id], `/orgs/${id}/command-reviews${query({ view: 'to_review', limit: PAGE })}`, id !== ''),
    useWaiting<Schemas['ConnectionReviewPage']>(['connection-reviews', id], `/orgs/${id}/connection-reviews${query({ view: 'to_review', limit: PAGE })}`, id !== ''),
    useWaiting<Schemas['SignInReviewPage']>(['sign-in-reviews'], `/sign-in-reviews${query({ view: 'to_review', limit: PAGE })}`, true),
    useWaiting<Schemas['AssetDeletionRequestPage']>(['asset-deletion-requests', id], `/orgs/${id}/asset-deletion-requests${query({ view: 'to_review', limit: PAGE })}`, id !== ''),
    useWaiting<Schemas['AccessRequestPage']>(['access-requests', id], `/orgs/${id}/access-requests${query({ view: 'to_approve', limit: PAGE })}`, id !== '' && workflow),
  ];
  const reviews = useMyReviews(id, recert).data;
  let n = 0;
  let more = false;
  for (const l of lists) {
    if (!l.data) continue;
    n += l.data.items.length;
    more ||= l.data.next_cursor !== undefined && l.data.next_cursor !== '';
  }
  n += reviews?.items.filter((r) => r.pending > 0).length ?? 0;
  return { n, more };
}
