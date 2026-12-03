// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Supervision scopes (ADR-0069): who oversees whom. A supervisor sees the
 * sessions of the people their links reach, at any depth.
 */

export type SupervisionLink = Schemas['SupervisionLink'];
export type SupervisionParty = Schemas['SupervisionParty'];
export type SupervisionLinkCreate = Schemas['SupervisionLinkCreate'];
export type SupervisionScope = Schemas['SupervisionScope'];

const PAGE = 50;

/** The links, 50 at a time, filtered on the server. */
export function useSupervisionLinks(org: string, q: string, enabled: boolean) {
  return useInfiniteQuery({
    queryKey: ['supervision', org, 'links', q],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['SupervisionLinkPage']>('GET', `/orgs/${org}/supervision-links${query({ limit: PAGE, q, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

/** Who a member sees, 50 at a time: the caller's own scope without `user`. */
export function useSupervisionScope(org: string, user: string, q: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['supervision', org, 'scope', user, q],
    queryFn: ({ signal, pageParam }) =>
      api<SupervisionScope>('GET', `/orgs/${org}/supervision-scope${query({ limit: PAGE, user_id: user, q, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

/** How far the caller sees: the whole organization, or so many members. */
export function useMyScope(org: string, enabled: boolean) {
  return useQuery({
    queryKey: ['supervision', org, 'mine'],
    queryFn: ({ signal }) => api<SupervisionScope>('GET', `/orgs/${org}/supervision-scope?limit=1`, undefined, signal),
    staleTime: 60_000,
    enabled: enabled && org !== '',
  });
}

/**
 * Members whose username or display name contains q, searched on the
 * server, 30 at a time: what a member picker shows, however many members
 * the organization has.
 */
export function useMemberSearch(org: string, q: string, enabled = true) {
  return useQuery({
    queryKey: ['members', org, 'search', q],
    queryFn: ({ signal }) => api<Schemas['UserPage']>('GET', `/orgs/${org}/members${query({ limit: 30, q })}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

function useAfterChange(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['supervision', org] });
}

export function useAddSupervisionLink(org: string) {
  const after = useAfterChange(org);
  return useMutation({
    mutationFn: (body: SupervisionLinkCreate) => api<SupervisionLink>('POST', `/orgs/${org}/supervision-links`, body),
    onSettled: after,
  });
}

export function useRemoveSupervisionLink(org: string) {
  const after = useAfterChange(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/supervision-links/${id}`),
    onSettled: after,
  });
}
