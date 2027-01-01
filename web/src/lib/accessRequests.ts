// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Access requests and approval workflows: premium Access Workflow, served
 * by its module behind the core API (ADR-0075). The pages show only when
 * the installation reaches the module; once the license no longer entitles
 * it, they stay readable and the requests can still be ended.
 */

export type ModuleState = Schemas['ModuleState'];
export type AccessRequest = Schemas['AccessRequest'];
export type AccessRequestStatus = Schemas['AccessRequestStatus'];
export type AccessRequestCreate = Schemas['AccessRequestCreate'];
export type RequestableAccount = Schemas['RequestableAccount'];
export type ApprovalWorkflow = Schemas['ApprovalWorkflow'];
export type ApprovalWorkflowInput = Schemas['ApprovalWorkflowInput'];
export type ApprovalStageInput = Schemas['ApprovalStageInput'];
export type ApprovalWorkflowVersion = Schemas['ApprovalWorkflowVersion'];
export type ApprovalWorkflowSimulation = Schemas['ApprovalWorkflowSimulation'];
export type ApprovalWorkflowSimulationResult = Schemas['ApprovalWorkflowSimulationResult'];
export type RequestView = 'mine' | 'to_approve' | 'all';

export const REQUEST_STATUSES: readonly AccessRequestStatus[] = ['pending', 'approved', 'denied', 'cancelled', 'expired', 'revoked', 'ended'];

/** Longest access a request may ask, in minutes (31 days, the core's limit). */
export const MAX_REQUEST_MINUTES = 44640;

const PAGE = 50;

/** Which premium modules the organization can use. */
export function useModules(org: string) {
  return useQuery({
    queryKey: ['modules', org],
    queryFn: ({ signal }) => api<Schemas['ModuleList']>('GET', `/orgs/${org}/modules`, undefined, signal),
    enabled: org !== '',
    staleTime: 60_000,
  });
}

/**
 * Access Workflow's state for the current organization: absent while
 * unknown, or when the installation does not reach the module.
 */
export function useAccessWorkflow(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'access-workflow');
  return m?.configured ? m : undefined;
}

/** Requests of one view, newest first, 50 at a time. */
export function useAccessRequests(org: string, view: RequestView, status: AccessRequestStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['access-requests', org, 'list', view, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['AccessRequestPage']>('GET', `/orgs/${org}/access-requests${query({ view, status, limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    // Approvals happen elsewhere: the lists follow without a reload.
    refetchInterval: 30_000,
  });
}

/** One request, read when it is not in the list shown (a link). */
export function useAccessRequest(org: string, id: string, enabled = true) {
  return useQuery({
    queryKey: ['access-requests', org, 'one', id],
    queryFn: ({ signal }) => api<AccessRequest>('GET', `/orgs/${org}/access-requests/${id}`, undefined, signal),
    enabled: enabled && org !== '' && id !== '',
    retry: false,
  });
}

/** The accounts the caller may ask access to, searched on the server. */
export function useRequestTargets(org: string, q: string, enabled = true) {
  return useQuery({
    queryKey: ['access-requests', org, 'targets', q],
    queryFn: ({ signal }) => api<Schemas['RequestableAccountPage']>('GET', `/orgs/${org}/access-request-targets${query({ q, limit: 30 })}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

/** The duration and the start that apply: what was asked, or what an approver changed since. */
export function inForce(r: AccessRequest): { duration: number; startsAt: string | undefined } {
  return { duration: r.adjusted_duration_minutes ?? r.duration_minutes, startsAt: r.adjusted_starts_at ?? r.starts_at };
}

/** What the page shows of r, sent with an approval: the server refuses it when another approver changed it since. */
export function seen(r: AccessRequest): Pick<Schemas['AccessRequestApprove'], 'seen_duration_minutes' | 'seen_starts_at'> {
  const { duration, startsAt } = inForce(r);
  return { seen_duration_minutes: duration, ...(startsAt ? { seen_starts_at: startsAt } : {}) };
}

/** Approves, with another duration or start when the approver changed them. */
function useApprove(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, comment, ...change }: { id: string } & Schemas['AccessRequestApprove']) =>
      api<AccessRequest>('POST', `/orgs/${org}/access-requests/${id}/approve`, { ...(comment ? { comment } : {}), ...change }),
    // Refused too: the request may have changed since it was read.
    onSettled: () => qc.invalidateQueries({ queryKey: ['access-requests', org] }),
  });
}

/** One decision on a request; its answer refreshes the lists. */
function useStep(org: string, verb: 'deny' | 'cancel' | 'revoke') {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, comment }: { id: string; comment?: string }) =>
      api<AccessRequest>('POST', `/orgs/${org}/access-requests/${id}/${verb}`, verb === 'cancel' ? undefined : comment ? { comment } : {}),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['access-requests', org] }),
  });
}

/** Asks, decides and ends requests. */
export function useRequestActions(org: string) {
  const qc = useQueryClient();
  return {
    create: useMutation({
      mutationFn: (body: AccessRequestCreate) => api<AccessRequest>('POST', `/orgs/${org}/access-requests`, body),
      onSuccess: () => qc.invalidateQueries({ queryKey: ['access-requests', org] }),
    }),
    approve: useApprove(org),
    deny: useStep(org, 'deny'),
    cancel: useStep(org, 'cancel'),
    revoke: useStep(org, 'revoke'),
  };
}

/** The approval workflows, by priority, 50 at a time. */
export function useWorkflows(org: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['approval-workflows', org],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['ApprovalWorkflowPage']>('GET', `/orgs/${org}/approval-workflows${query({ limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: enabled && org !== '',
  });
}

export function useSaveWorkflow(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: ApprovalWorkflowInput }) =>
      id ? api<ApprovalWorkflow>('PUT', `/orgs/${org}/approval-workflows/${id}`, body) : api<ApprovalWorkflow>('POST', `/orgs/${org}/approval-workflows`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['approval-workflows', org] }),
  });
}

/** Saves, publishes or drops a draft (premium ADR-0012). */
export function useWorkflowDraft(org: string) {
  const qc = useQueryClient();
  const done = () => qc.invalidateQueries({ queryKey: ['approval-workflows', org] });
  return {
    save: useMutation({
      mutationFn: ({ id, body }: { id: string; body: ApprovalWorkflowInput }) => api<ApprovalWorkflow>('PUT', `/orgs/${org}/approval-workflows/${id}/draft`, body),
      onSuccess: done,
    }),
    discard: useMutation({
      mutationFn: (id: string) => api<ApprovalWorkflow>('DELETE', `/orgs/${org}/approval-workflows/${id}/draft`),
      onSuccess: done,
    }),
  };
}

/** The published versions of a workflow, newest first. */
export function useWorkflowVersions(org: string, id: string, enabled = true) {
  return useQuery({
    queryKey: ['approval-workflows', org, 'versions', id],
    queryFn: ({ signal }) => api<Schemas['ApprovalWorkflowVersionList']>('GET', `/orgs/${org}/approval-workflows/${id}/versions`, undefined, signal),
    enabled: enabled && org !== '' && id !== '',
  });
}

/** Tries a workflow with a made-up request; nothing is recorded. */
export function useSimulateWorkflow(org: string) {
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ApprovalWorkflowSimulation }) =>
      api<ApprovalWorkflowSimulationResult>('POST', `/orgs/${org}/approval-workflows/${id}/simulate`, body),
  });
}

export function useDeleteWorkflow(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/approval-workflows/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['approval-workflows', org] }),
  });
}

/** A duration in minutes as days, hours and minutes ("2 j 4 h", "45 min"). */
export function formatMinutes(m: number, units: { d: string; h: string; min: string }): string {
  const d = Math.floor(m / 1440);
  const h = Math.floor((m % 1440) / 60);
  const min = m % 60;
  const parts: string[] = [];
  if (d) parts.push(`${String(d)} ${units.d}`);
  if (h) parts.push(`${String(h)} ${units.h}`);
  if (min || parts.length === 0) parts.push(`${String(min)} ${units.min}`);
  return parts.join(' ');
}
