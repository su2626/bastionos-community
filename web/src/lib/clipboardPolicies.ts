// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

export type ClipboardPolicy = Schemas['ClipboardPolicy'];
export type ClipboardPolicyInput = Schemas['ClipboardPolicyInput'];

/** The clipboard policies whose name contains q, in the order they are tried (ADR-0160). One page of 200. */
export function useClipboardPolicies(org: string, q: string) {
  return useQuery({
    queryKey: ['clipboard-policies', org, q],
    queryFn: ({ signal }) =>
      api<Schemas['ClipboardPolicyPage']>('GET', `/orgs/${org}/clipboard-policies?limit=200${q ? `&q=${encodeURIComponent(q)}` : ''}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: org !== '',
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['clipboard-policies', org] });
}

export function useSaveClipboardPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: ClipboardPolicyInput }) =>
      id
        ? api<ClipboardPolicy>('PUT', `/orgs/${org}/clipboard-policies/${id}`, body)
        : api<ClipboardPolicy>('POST', `/orgs/${org}/clipboard-policies`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteClipboardPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/clipboard-policies/${id}`),
    onSuccess: invalidate,
  });
}

