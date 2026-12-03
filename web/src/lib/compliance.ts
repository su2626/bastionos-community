// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useModules } from './accessRequests';
import { ApiError, api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Compliance Center: premium module served behind the core API (premium
 * ADR-0005, core ADR-0079). Access recertification campaigns review the
 * roles, group memberships and policy subjects members hold; reviewers
 * keep or revoke each one, never their own. Evidence packs are a document
 * of the access controls at one instant, whose SHA-256 the audit chain
 * records. The pages show only when the installation reaches the module;
 * once the license no longer entitles it, everything stays readable.
 */

export type ModuleState = Schemas['ModuleState'];
export type Campaign = Schemas['RecertificationCampaign'];
export type CampaignInput = Schemas['RecertificationCampaignInput'];
export type CampaignStatus = Schemas['RecertificationCampaignStatus'];
export type RecertificationKind = Schemas['RecertificationKind'];
export type RecertificationItem = Schemas['RecertificationItem'];
export type DecisionResult = Schemas['RecertificationDecisionResult']['results'][number];
export type Review = Schemas['RecertificationReviewList']['items'][number];
export type EvidencePack = Schemas['EvidencePack'];
export type EvidenceSchedule = Schemas['EvidenceSchedule'];

export const KINDS: readonly RecertificationKind[] = ['role', 'group', 'policy'];
export const CAMPAIGN_STATUSES: readonly CampaignStatus[] = ['open', 'collecting', 'closed', 'failed'];
export type ItemFilter = '' | 'pending' | 'kept' | 'revoked' | 'refused' | 'manual';
export const ITEM_FILTERS: readonly ItemFilter[] = ['pending', 'kept', 'revoked', 'refused', 'manual'];

/** At most this many items are decided per call, as the module takes them. */
export const DECIDE_BATCH = 200;

/**
 * Compliance Center's state for the current organization: absent while
 * unknown, or when the installation does not reach the module.
 */
export function useCompliance(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'compliance-center');
  return m?.configured ? m : undefined;
}

/** Whether a campaign or pack is still being made, to follow it without a reload. */
const busy = (s: string) => s === 'collecting' || s === 'running';

/** The campaigns, newest first, filtered by status on the server. */
export function useCampaigns(org: string, status: CampaignStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['compliance', org, 'campaigns', status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['RecertificationCampaignPage']>(
        'GET',
        `/orgs/${org}/recertification-campaigns${query({ status, limit: 50, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.items.some((c) => busy(c.status))) ? 3_000 : 60_000),
  });
}

/** One campaign: a reader of the module, or one of its reviewers. */
export function useCampaign(org: string, id: string, enabled = true) {
  return useQuery({
    queryKey: ['compliance', org, 'campaign', id],
    queryFn: ({ signal }) => api<Campaign>('GET', `/orgs/${org}/recertification-campaigns/${id}`, undefined, signal),
    enabled: enabled && org !== '' && id !== '',
    refetchInterval: (q) => (q.state.data && busy(q.state.data.status) ? 3_000 : 60_000),
    retry: (n, e) => !(e instanceof ApiError && (e.status === 403 || e.status === 404)) && n < 2,
  });
}

export interface ItemQuery {
  decision: ItemFilter;
  kind: RecertificationKind | '';
  q: string;
}

/** A campaign's items by user name, filtered on the server; a reviewer never sees their own. */
export function useCampaignItems(org: string, campaign: string, f: ItemQuery, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['compliance', org, 'items', campaign, f.decision, f.kind, f.q],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['RecertificationItemPage']>(
        'GET',
        `/orgs/${org}/recertification-items${query({ campaign_id: campaign, decision: f.decision, kind: f.kind, q: f.q, limit: 100, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '' && campaign !== '',
  });
}

/** The open campaigns the caller reviews, soonest due first. */
export function useMyReviews(org: string, enabled = true) {
  return useQuery({
    queryKey: ['compliance', org, 'reviews'],
    queryFn: ({ signal }) => api<Schemas['RecertificationReviewList']>('GET', `/orgs/${org}/recertification-reviews`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: 60_000,
  });
}

/** The evidence packs, newest first. */
export function usePacks(org: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['compliance', org, 'packs'],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['EvidencePackPage']>('GET', `/orgs/${org}/evidence-packs${query({ limit: 20, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: enabled && org !== '',
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.items.some((x) => busy(x.status))) ? 3_000 : 60_000),
  });
}

/** The pack schedule; null when none is set. */
export function useSchedule(org: string, enabled = true) {
  return useQuery({
    queryKey: ['compliance', org, 'schedule'],
    queryFn: async ({ signal }) => {
      try {
        return await api<EvidenceSchedule>('GET', `/orgs/${org}/evidence-schedule`, undefined, signal);
      } catch (e) {
        if (e instanceof ApiError && e.status === 404 && e.code === 'NOT_FOUND') return null;
        throw e;
      }
    },
    enabled: enabled && org !== '',
  });
}

/** Where a pack is downloaded from: the session cookie suffices for a GET. */
export function packContentURL(org: string, id: string): string {
  return `/api/v1/orgs/${org}/evidence-packs/${id}/content`;
}

/** What the decisions of one call did, added up across the calls. */
export interface DecideTotal {
  decided: number;
  /** Item codes that left items undecided (SELF_REVIEW, ALREADY_DECIDED, a core refusal), with their count. */
  refused: Record<string, number>;
}

/** Launches and ends campaigns, decides items, makes packs and sets their schedule. */
export function useComplianceActions(org: string) {
  const qc = useQueryClient();
  const onSettled = () => qc.invalidateQueries({ queryKey: ['compliance', org] });
  return {
    launch: useMutation({
      mutationFn: (body: CampaignInput) => api<Campaign>('POST', `/orgs/${org}/recertification-campaigns`, body),
      onSettled,
    }),
    close: useMutation({
      mutationFn: (id: string) => api<Campaign>('POST', `/orgs/${org}/recertification-campaigns/${id}/close`),
      onSettled,
    }),
    /** Keeps or revokes the items named, 200 at a time. */
    decide: useMutation({
      mutationFn: async ({ ids, decision, comment }: { ids: string[]; decision: 'keep' | 'revoke'; comment: string }) => {
        const total: DecideTotal = { decided: 0, refused: {} };
        for (let i = 0; i < ids.length; i += DECIDE_BATCH) {
          const r = await api<Schemas['RecertificationDecisionResult']>('POST', `/orgs/${org}/recertification-items/decide`, {
            item_ids: ids.slice(i, i + DECIDE_BATCH),
            decision,
            comment,
          });
          for (const x of r.results) {
            if (x.code) total.refused[x.code] = (total.refused[x.code] ?? 0) + 1;
            else total.decided++;
          }
        }
        return total;
      },
      onSettled,
    }),
    makePack: useMutation({
      mutationFn: () => api<EvidencePack>('POST', `/orgs/${org}/evidence-packs`),
      onSettled,
    }),
    setSchedule: useMutation({
      mutationFn: (days: number) => api<EvidenceSchedule>('PUT', `/orgs/${org}/evidence-schedule`, { interval_days: days }),
      onSettled,
    }),
    stopSchedule: useMutation({
      mutationFn: () => api<undefined>('DELETE', `/orgs/${org}/evidence-schedule`),
      onSettled,
    }),
  };
}
