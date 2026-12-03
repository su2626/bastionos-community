// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

export type CommandPolicy = Schemas['CommandPolicy'];
export type CommandPolicyInput = Schemas['CommandPolicyInput'];
export type CommandPolicyAction = Schemas['CommandPolicyAction'];
export type CommandPolicyMatch = Schemas['CommandPolicyMatch'];
export type CommandSimulation = Schemas['CommandSimulation'];
export type CommandSimulationResult = Schemas['CommandSimulationResult'];

export const COMMAND_ACTIONS: readonly CommandPolicyAction[] = ['deny', 'review', 'alert', 'allow'];
export const COMMAND_MATCHES: readonly CommandPolicyMatch[] = ['exact', 'contains', 'regex'];
/** The protocols whose commands the gateways read: a shell line, SQL, a database command or a Kubernetes request. */
export const COMMAND_PROTOCOLS = ['ssh', 'telnet', 'postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'] as const;

/**
 * The command policies whose name contains q, searched on the server, in
 * the order they are tried. One page of 200: more asks for a narrower search.
 */
export function useCommandPolicies(org: string, q: string) {
  return useQuery({
    queryKey: ['command-policies', org, q],
    queryFn: ({ signal }) =>
      api<Schemas['CommandPolicyPage']>('GET', `/orgs/${org}/command-policies?limit=200${q ? `&q=${encodeURIComponent(q)}` : ''}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: org !== '',
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['command-policies', org] });
}

export function useSaveCommandPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: CommandPolicyInput }) =>
      id
        ? api<CommandPolicy>('PUT', `/orgs/${org}/command-policies/${id}`, body)
        : api<CommandPolicy>('POST', `/orgs/${org}/command-policies`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteCommandPolicy(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/command-policies/${id}`),
    onSuccess: invalidate,
  });
}

export function useSimulateCommand(org: string) {
  return useMutation({
    mutationFn: (body: CommandSimulation) => api<CommandSimulationResult>('POST', `/orgs/${org}/command-simulation`, body),
  });
}

/** One pattern per line; empty lines dropped, the rest kept as written. */
export function splitPatterns(text: string): string[] {
  return text.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.trim() !== '');
}
