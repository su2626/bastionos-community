// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useModules } from './accessRequests';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Security Intelligence: premium module served behind the core API
 * (premium ADR-0008, core ADR-0087). It reads each organization's sign-ins
 * and access decisions once a minute, learns what is usual for each member,
 * scans the accounts daily and raises findings. It alerts and never blocks.
 * Once the license ends, nothing more is read and findings stay readable
 * and closable.
 */

export type ModuleState = Schemas['ModuleState'];
export type Finding = Schemas['SecurityFinding'];
export type FindingStatus = Schemas['SecurityFindingStatus'];
export type Severity = Schemas['SecuritySeverity'];
export type Rule = Schemas['SecurityRule'];
export type Summary = Schemas['SecuritySummary'];

export const SEVERITIES: readonly Severity[] = ['high', 'medium', 'low'];
export const RULES: readonly Rule[] = [
  'sign_in_failures',
  'sign_in_spray',
  'new_source',
  'unusual_hour',
  'access_denied_burst',
  'access_spread',
  'first_privileged_access',
  'secret_stale',
  'secret_missing',
  'dormant_account',
];

/** Security Intelligence's state: absent while unknown, or when the installation does not reach the module. */
export function useSecurity(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'security-intelligence');
  return m?.configured ? m : undefined;
}

export function useSecuritySummary(org: string, enabled = true) {
  return useQuery({
    queryKey: ['security', org, 'summary'],
    queryFn: ({ signal }) => api<Summary>('GET', `/orgs/${org}/security/summary`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: 60_000,
  });
}

export interface FindingQuery {
  /** '' lists the open and acknowledged ones. */
  status: FindingStatus | '';
  severity: Severity | '';
  rule: Rule | '';
}

/** The findings, most recently seen first, filtered and paged on the server. */
export function useFindings(org: string, f: FindingQuery, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['security', org, 'findings', f.status, f.severity, f.rule],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['SecurityFindingPage']>(
        'GET',
        `/orgs/${org}/security/findings${query({ status: f.status, severity: f.severity, rule: f.rule, limit: 50, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    refetchInterval: 60_000,
  });
}

/** Acknowledges, resolves or opens again a finding, audited by the core. */
export function useSetFindingStatus(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: Schemas['SecurityFindingStatusChange'] & { id: string }) =>
      api<Finding>('POST', `/orgs/${org}/security/findings/${id}/status`, body),
    onSettled: () => qc.invalidateQueries({ queryKey: ['security', org] }),
  });
}

/** Who or what a finding is about, in one line: names, never secrets. */
export function subjectOf(f: Finding): string {
  const parts: string[] = [];
  if (f.username) parts.push(f.username);
  if (f.account) parts.push(f.asset ? `${f.account}@${f.asset}` : f.account);
  if (f.source_ip) parts.push(f.source_ip);
  return parts.join(' · ');
}
