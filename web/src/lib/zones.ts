// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * Zones (ADR-0040): assets the gateways reach through a jump host, signed in
 * on it as the zone's jump account, or through a site connector (ADR-0042).
 */

export type Zone = Schemas['Zone'];
export type ZoneCreate = Schemas['ZoneCreate'];
export type ZoneUpdate = Schemas['ZoneUpdate'];

/** What a zone is reached through, in a few words: its jump host or its connector. */
export function zoneWay(z: Zone): string {
  return z.connector_name ?? z.jump_asset_name ?? '';
}

/** The nil UUID: takes an asset out of its zone. */
export const NO_ZONE = '00000000-0000-0000-0000-000000000000';

export function useZones(org: string, q: string, cursor?: string, enabled = true) {
  return useQuery({
    queryKey: ['inventory', org, 'zones', q, cursor ?? ''],
    queryFn: ({ signal }) => api<Schemas['ZonePage']>('GET', `/orgs/${org}/zones${query({ q: q || undefined, cursor, limit: 50 })}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
  });
}

export function useZone(org: string, id: string) {
  return useQuery({
    queryKey: ['inventory', org, 'zone', id],
    queryFn: ({ signal }) => api<Zone>('GET', `/orgs/${org}/zones/${id}`, undefined, signal),
    enabled: org !== '' && id !== '',
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['inventory', org] });
}

export function useCreateZone(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (body: ZoneCreate) => api<Zone>('POST', `/orgs/${org}/zones`, body),
    onSuccess: invalidate,
  });
}

export function useUpdateZone(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ZoneUpdate }) => api<Zone>('PATCH', `/orgs/${org}/zones/${id}`, body),
    onSuccess: invalidate,
  });
}

export function useDeleteZone(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/zones/${id}`),
    onSuccess: invalidate,
  });
}
