// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Sign-in rules (ADR-0137): installation-wide rules on the sign-in
 * itself, tried in priority order; a review rule holds the sign-in until
 * one of its reviewers confirms it.
 */

export type SignInRule = Schemas['SignInRule'];
export type SignInCondition = Schemas['SignInCondition'];
export type SignInRuleInput = Schemas['SignInRuleInput'];
export type SignInRuleAction = Schemas['SignInRuleAction'];
export type SignInClient = Schemas['SignInClient'];
export type SignInReview = Schemas['SignInReview'];
export type SignInRuleDecision = Schemas['SignInRuleDecision'];
export type SignInView = 'to_review' | 'mine' | 'notices' | 'all';
export type SignInReviewStatus = Schemas['SignInReviewStatus'];

export const SIGN_IN_ACTIONS: readonly SignInRuleAction[] = ['allow', 'deny', 'review', 'notify'];
export const SIGN_IN_CLIENTS: readonly SignInClient[] = ['console', 'ssh'];

const rulesKey = ['installation', 'sign-in-rules'] as const;

export function useSignInRules(enabled = true) {
  return useQuery({
    queryKey: rulesKey,
    queryFn: ({ signal }) => api<Schemas['SignInRuleList']>('GET', '/installation/sign-in-rules', undefined, signal),
    enabled,
  });
}

/** Creates (no id) or replaces a rule. */
export function useSaveSignInRule() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: SignInRuleInput }) =>
      id ? api<SignInRule>('PUT', `/installation/sign-in-rules/${id}`, body) : api<SignInRule>('POST', '/installation/sign-in-rules', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey }),
  });
}

export function useDeleteSignInRule() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/installation/sign-in-rules/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey }),
  });
}

/** What the rules decide for a sign-in, without signing anyone in. */
export function useCheckSignInRules() {
  return useMutation({
    mutationFn: (body: Schemas['SignInRuleCheck']) => api<SignInRuleDecision>('POST', '/installation/sign-in-rules/check', body),
  });
}

/** The review that holds the current sign-in; followed closely, the user is waiting. */
export function useMySignInReview(enabled: boolean) {
  return useQuery({
    queryKey: ['session', 'sign-in-review'],
    queryFn: ({ signal }) => api<SignInReview>('GET', '/auth/sign-in-review', undefined, signal),
    enabled,
    refetchInterval: (q) => (q.state.data?.status === 'pending' ? 3_000 : false),
  });
}

const PAGE = 50;

/** Sign-in reviews of one view, newest first. */
export function useSignInReviews(view: SignInView, status: SignInReviewStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['sign-in-reviews', view, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['SignInReviewPage']>('GET', `/sign-in-reviews${query({ view, status, limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled,
    // Someone is waiting to sign in: new ones show within seconds.
    refetchInterval: view === 'to_review' ? 5_000 : 30_000,
  });
}

export function useDecideSignIn() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, approve, comment }: { id: string; approve: boolean; comment: string }) =>
      api<SignInReview>('POST', `/sign-in-reviews/${id}/${approve ? 'approve' : 'deny'}`, comment ? { comment } : {}),
    onSettled: () => qc.invalidateQueries({ queryKey: ['sign-in-reviews'] }),
  });
}
