// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, fetchAll, type Schemas } from './http';

export type AccessPolicy = Schemas['AccessPolicy'];
export type AccessPolicyInput = Schemas['AccessPolicyInput'];
export type ScheduleWindow = Schemas['ScheduleWindow'];
export type Weekday = Schemas['Weekday'];
export type AccessSimulation = Schemas['AccessSimulation'];
export type AccessDecision = Schemas['AccessDecision'];
export type User = Schemas['User'];
export type Group = Schemas['Group'];
export type Account = Schemas['Account'];
export type Asset = Schemas['Asset'];

export type PolicyAction = Schemas['PolicyAction'];

export const WEEKDAYS: readonly Weekday[] = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

/** The actions of a policy (ADR-0024, ADR-0093), in their canonical order. */
export const ACTIONS: readonly PolicyAction[] = ['connect', 'download', 'export', 'upload'];

/** What a policy written without actions does: an allow grants shells and commands, a deny takes everything. */
export function defaultActions(effect: AccessPolicy['effect']): PolicyAction[] {
  return effect === 'deny' ? [...ACTIONS] : ['connect'];
}

export function usePolicies(org: string, enabled = true) {
  return useQuery({
    queryKey: ['policies', org],
    queryFn: ({ signal }) => fetchAll<AccessPolicy>(`/orgs/${org}/access-policies?limit=500`, signal),
    enabled,
  });
}

/** Members of the organization, for the subject picker and the simulation. */
export function useMembers(org: string, enabled = true) {
  return useQuery({
    queryKey: ['members', org],
    queryFn: ({ signal }) => fetchAll<User>(`/orgs/${org}/members?limit=500`, signal),
    enabled,
  });
}

export function useGroups(org: string, enabled = true) {
  return useQuery({
    queryKey: ['groups', org],
    queryFn: ({ signal }) => fetchAll<Group>(`/orgs/${org}/groups?limit=500`, signal),
    enabled,
  });
}

/**
 * Groups whose name contains q, searched on the server, 30 at a time: what
 * a group picker shows, however many groups the organization has.
 */
export function useGroupSearch(org: string, q: string, enabled = true) {
  return useQuery({
    queryKey: ['groups', org, 'search', q],
    queryFn: ({ signal }) =>
      api<Schemas['GroupPage']>('GET', `/orgs/${org}/groups?limit=30${q ? `&q=${encodeURIComponent(q)}` : ''}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** Every asset of the organization: target picker and labels. */
export function useAllAssets(org: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'all-assets'],
    queryFn: ({ signal }) => fetchAll<Asset>(`/orgs/${org}/assets?limit=500`, signal),
    enabled,
  });
}

/** The accounts named by id, to label account targets. */
export function useAccountsById(org: string, ids: readonly string[]) {
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: ['inventory', org, 'account', id],
      queryFn: ({ signal }: { signal: AbortSignal }) => api<Account>('GET', `/orgs/${org}/accounts/${id}`, undefined, signal),
      staleTime: 60_000,
    })),
  });
}

function useInvalidatePolicies(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['policies', org] });
}

export function useSavePolicy(org: string) {
  const invalidate = useInvalidatePolicies(org);
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: AccessPolicyInput }) =>
      id
        ? api<AccessPolicy>('PUT', `/orgs/${org}/access-policies/${id}`, body)
        : api<AccessPolicy>('POST', `/orgs/${org}/access-policies`, body),
    onSuccess: invalidate,
  });
}

export function useDeletePolicy(org: string) {
  const invalidate = useInvalidatePolicies(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/access-policies/${id}`),
    onSuccess: invalidate,
  });
}

export function useSimulate(org: string) {
  return useMutation({
    mutationFn: (body: AccessSimulation) => api<AccessDecision>('POST', `/orgs/${org}/access-simulation`, body),
  });
}

/** Splits a free-text list (commas, spaces or new lines) into its distinct items. */
export function splitList(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter(Boolean))];
}

/**
 * Client addresses as typed, one field for both forms (ADR-0160): networks
 * (`10.0.0.0/8`, a single address) and ranges (`10.0.0.1-10.0.0.50`).
 */
export function splitAddresses(text: string): { cidrs: string[]; ranges: string[] } {
  const all = splitList(text.replace(/\s*-\s*/g, '-'));
  return { cidrs: all.filter((x) => !x.includes('-')), ranges: all.filter((x) => x.includes('-')) };
}

/**
 * Days as the shortest readable runs: mon,tue,wed,thu,fri → "mon–fri";
 * label maps a day to its display name.
 */
export function dayRuns(days: readonly Weekday[], label: (d: Weekday) => string): string {
  const idx = WEEKDAYS.map((d) => days.includes(d));
  const runs: string[] = [];
  for (let i = 0; i < 7; i++) {
    if (!idx[i]) continue;
    let j = i;
    while (j + 1 < 7 && idx[j + 1]) j++;
    const a = WEEKDAYS[i] as Weekday;
    const b = WEEKDAYS[j] as Weekday;
    runs.push(j - i >= 2 ? `${label(a)}–${label(b)}` : j === i ? label(a) : `${label(a)},${label(b)}`);
    i = j;
  }
  return runs.join(',');
}

/** A datetime-local value ("2026-11-17T09:30") from an RFC 3339 time, in local time. */
export function toLocalInput(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${String(d.getFullYear())}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** An RFC 3339 time from a datetime-local value, or undefined when empty. */
export function fromLocalInput(v: string): string | undefined {
  if (!v) return undefined;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}
