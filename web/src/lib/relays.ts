// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Access relays (ADR-0043): the Internet-facing points of entry of the
 * organization's external users. The relay entry of the central BastionOS
 * dials out to each of them and accepts there no other key than the one
 * whose fingerprint is declared.
 */

export type Relay = Schemas['Relay'];
export type RelayUpdate = Schemas['RelayUpdate'];

/** How often the lists ask again: the entry reports its links every 30 s. */
const REFRESH = 15_000;

export function useRelays(org: string, q: string, cursor?: string) {
  return useQuery({
    queryKey: ['inventory', org, 'relays', q, cursor ?? ''],
    queryFn: ({ signal }) => api<Schemas['RelayPage']>('GET', `/orgs/${org}/relays${query({ q: q || undefined, cursor, limit: 50 })}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: org !== '',
    refetchInterval: REFRESH,
  });
}

export function useRelay(org: string, id: string) {
  return useQuery({
    queryKey: ['inventory', org, 'relay', id],
    queryFn: ({ signal }) => api<Relay>('GET', `/orgs/${org}/relays/${id}`, undefined, signal),
    enabled: org !== '' && id !== '',
    refetchInterval: REFRESH,
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['inventory', org] });
}

export function useCreateRelay(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (body: Schemas['RelayCreate']) => api<Relay>('POST', `/orgs/${org}/relays`, body),
    onSuccess: invalidate,
  });
}

export function useUpdateRelay(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: RelayUpdate }) => api<Relay>('PATCH', `/orgs/${org}/relays/${id}`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteRelay(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/relays/${id}`),
    onSuccess: invalidate,
  });
}

/** A fingerprint as the relay prints it: "SHA256:" and 43 base64 characters. */
export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
export const PUBLIC_NAME = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$/;

/** host:port, the host a name or an address (IPv6 in brackets). */
export function validAddress(s: string): boolean {
  const m = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})$/.exec(s);
  if (!m) return false;
  const port = Number(m[2]);
  return port >= 1 && port <= 65535 && String(port) === m[2];
}
