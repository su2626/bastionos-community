// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Site connectors (ADR-0042): programs at a customer's site that dial out
 * to the central SSH gateway, which reaches the assets of their zones
 * through that link. A connector's token is shown once, when it is created
 * or replaced.
 */

export type Connector = Schemas['Connector'];
export type ConnectorUpdate = Schemas['ConnectorUpdate'];

/** How often the lists ask again: a gateway reports its links every 30 s. */
const REFRESH = 15_000;

export function useConnectors(org: string, q: string, cursor?: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'connectors', q, cursor ?? ''],
    queryFn: ({ signal }) => api<Schemas['ConnectorPage']>('GET', `/orgs/${org}/connectors${query({ q: q || undefined, cursor, limit: 50 })}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    refetchInterval: REFRESH,
  });
}

export function useConnector(org: string, id: string) {
  return useQuery({
    queryKey: ['inventory', org, 'connector', id],
    queryFn: ({ signal }) => api<Connector>('GET', `/orgs/${org}/connectors/${id}`, undefined, signal),
    enabled: org !== '' && id !== '',
    refetchInterval: REFRESH,
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['inventory', org] });
}

export function useCreateConnector(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (body: Schemas['ConnectorCreate']) => api<Schemas['ConnectorWithToken']>('POST', `/orgs/${org}/connectors`, body),
    onSuccess: invalidate,
  });
}

export function useUpdateConnector(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ConnectorUpdate }) => api<Connector>('PATCH', `/orgs/${org}/connectors/${id}`, body),
    onSuccess: invalidate,
  });
}

export function useNewConnectorToken(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<Schemas['ConnectorToken']>('POST', `/orgs/${org}/connectors/${id}/token`),
    onSuccess: invalidate,
  });
}

export function useDeleteConnector(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/connectors/${id}`),
    onSuccess: invalidate,
  });
}
