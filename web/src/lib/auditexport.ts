// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Audit export (ADR-0050): the installation's administrators send the
 * audit events to Loki, Elasticsearch, OpenSearch, Syslog or NATS
 * JetStream (ADR-0061). Delivery is
 * at least once and never skips an event: an outage only grows the
 * backlog, which each destination shows with its last delivery and error.
 */

export type AuditDestination = Schemas['AuditDestination'];
export type AuditDestinationCreate = Schemas['AuditDestinationCreate'];
export type AuditDestinationUpdate = Schemas['AuditDestinationUpdate'];
export type AuditKind = Schemas['AuditDestinationKind'];
export type AuditAuth = Schemas['AuditDestinationAuth'];
export type AuditCategory = Schemas['AuditCategory'];

export const KINDS: AuditKind[] = ['loki', 'elasticsearch', 'opensearch', 'syslog', 'jetstream'];
export const CATEGORIES: AuditCategory[] = ['auth', 'admin', 'access', 'session', 'command', 'transfer', 'recording'];

/** The authentications a kind of destination accepts. */
export function authsOf(kind: AuditKind): AuditAuth[] {
  if (kind === 'syslog') return ['none'];
  if (kind === 'loki') return ['none', 'basic', 'bearer'];
  if (kind === 'jetstream') return ['none', 'creds', 'basic', 'bearer'];
  return ['none', 'basic', 'bearer', 'api_key'];
}

/** Mirrors the server's check of an endpoint (the server decides). */
export function validEndpoint(kind: AuditKind, v: string): boolean {
  if (kind === 'syslog') {
    const m = /^(\[[0-9a-fA-F:.]+\]|[^\s:/[\]]+):(\d{1,5})$/.exec(v);
    return m !== null && Number(m[2]) >= 1 && Number(m[2]) <= 65535;
  }
  if (kind === 'jetstream') {
    const m = /^(tls|nats):\/\/(\[[0-9a-fA-F:.]+\]|[^\s:/@[\]]+)(:(\d{1,5}))?\/?$/.exec(v);
    if (m === null || (m[4] !== undefined && (Number(m[4]) < 1 || Number(m[4]) > 65535))) return false;
    return m[1] === 'tls' || m[2] === 'localhost' || m[2] === '127.0.0.1' || m[2] === '[::1]';
  }
  try {
    const u = new URL(v);
    if (u.username || u.password || u.search || u.hash) return false;
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]');
  } catch {
    return false;
  }
}

const key = ['audit-destinations'] as const;

export function useAuditDestinations(enabled = true) {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<Schemas['AuditDestinationList']>('GET', '/audit-destinations', undefined, signal),
    enabled,
    refetchInterval: 15_000,
  });
}

function useRefresh() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: key });
}

export function useCreateAuditDestination() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: AuditDestinationCreate) => api<AuditDestination>('POST', '/audit-destinations', body),
    onSettled: refresh,
  });
}

export function useUpdateAuditDestination() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: AuditDestinationUpdate }) => api<AuditDestination>('PATCH', `/audit-destinations/${id}`, body),
    onSettled: refresh,
  });
}

export function useDeleteAuditDestination() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/audit-destinations/${id}`),
    onSettled: refresh,
  });
}

export function useSetAuditSecret() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: ({ id, secret }: { id: string; secret: string }) => api<undefined>('PUT', `/audit-destinations/${id}/secret`, { secret }),
    onSettled: refresh,
  });
}

export function useSetAuditClientCertificate() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: ({ id, certificate, key }: { id: string; certificate: string; key: string }) =>
      api<AuditDestination>('PUT', `/audit-destinations/${id}/client-certificate`, { certificate_pem: certificate, key_pem: key }),
    onSettled: refresh,
  });
}

export function useRemoveAuditClientCertificate() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (id: string) => api<AuditDestination>('DELETE', `/audit-destinations/${id}/client-certificate`),
    onSettled: refresh,
  });
}

export function useTestAuditDestination() {
  return useMutation({
    mutationFn: (id: string) => api<{ delivered: boolean; error?: string }>('POST', `/audit-destinations/${id}/test`),
  });
}
