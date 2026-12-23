// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * The hosts' NTP sources (ADR-0156): one setting for the whole
 * installation, applied on each host by the bastionos command, which
 * reports what its time daemon says.
 */

export type TimeSync = Schemas['TimeSync'];
export type TimeSyncMode = Schemas['TimeSyncMode'];
export type TimeSyncHost = Schemas['TimeSyncHost'];

/** Bounds, as the server checks them. */
export const TIME_SYNC_MAX_SOURCES = 10;

const key = ['installation', 'time-sync'] as const;

export function useTimeSync(enabled = true) {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<TimeSync>('GET', '/installation/time-sync', undefined, signal),
    enabled,
    // The hosts report every minute.
    refetchInterval: 30_000,
  });
}

export function useSetTimeSync() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { mode: TimeSyncMode; sources: string[] }) => api<TimeSync>('PUT', '/installation/time-sync', body),
    onSuccess: (st) => {
      qc.setQueryData(key, st);
    },
  });
}

export function useForgetTimeSyncHost() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (node: string) => api<undefined>('DELETE', `/installation/time-sync/hosts/${encodeURIComponent(node)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  });
}

const DNS = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^\[?[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\]?$/;

/** A source the server may accept: an address or a name, without a port. The server checks it again. */
export function validSource(v: string): boolean {
  if (v.length > 253) return false;
  if (IPV4.test(v) || IPV6.test(v)) return true;
  return DNS.test(v) && !/^[\d.]+$/.test(v);
}

/** The sources typed one per line (or separated by commas or spaces), without blanks. */
export function sourceList(s: string): string[] {
  return s
    .split(/[\s,;]+/)
    .map((v) => v.trim())
    .filter((v) => v !== '');
}
