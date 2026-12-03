// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

export type Connection = Schemas['Connection'];

/** Longest reason the control plane accepts for a termination. */
export const MAX_TERMINATE_REASON = 500;

/** Whether the connection has not ended. */
export function isOpen(c: Connection): boolean {
  return c.status === 'authorized' || c.status === 'active';
}

/**
 * The organization's connections, newest first. The open ones are
 * refreshed every 5 seconds, the pace of the gateways' heartbeats.
 */
export function useConnections(org: string, open: boolean, cursor?: string, limit = 50) {
  return useQuery({
    queryKey: ['connections', org, open, cursor, limit],
    queryFn: ({ signal }) =>
      api<Schemas['ConnectionPage']>(
        'GET',
        `/orgs/${org}/connections${query({ open: open ? 'true' : undefined, cursor, limit })}`,
        undefined,
        signal,
      ),
    placeholderData: keepPreviousData,
    refetchInterval: open ? 5000 : false,
    enabled: org !== '',
  });
}

/** Asks for an open connection to end; the gateway closes it at its next heartbeat. */
export function useTerminateConnection(org: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api<Connection>('POST', `/orgs/${org}/connections/${id}/terminate`, { reason }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['connections', org] }),
  });
}

/** A duration in whole minutes or seconds, as "2 h 05", "12 min" or "40 s". */
export function duration(fromIso: string, to: Date): string {
  const s = Math.max(0, Math.floor((to.getTime() - new Date(fromIso).getTime()) / 1000));
  if (s < 60) return `${String(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${String(m)} min`;
  return `${String(Math.floor(m / 60))} h ${String(m % 60).padStart(2, '0')}`;
}

/** One connection of the organization. */
export function useConnection(org: string, id: string) {
  return useQuery({
    queryKey: ['connection', org, id],
    queryFn: ({ signal }) => api<Connection>('GET', `/orgs/${org}/connections/${id}`, undefined, signal),
    enabled: org !== '' && id !== '',
  });
}

/** A size in bytes, as "512 o", "2.0 Kio" or "3.1 Mio". */
export function size(n: number): string {
  if (n < 1024) return `${String(n)} o`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} Kio`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} Mio`;
  return `${(n / 1024 / 1024 / 1024).toFixed(1)} Gio`;
}

export type ConnectionActivity = Schemas['ConnectionActivity'];

/** Connections per day over the last days days, in the browser's time zone. */
export function useConnectionActivity(org: string, days: number, enabled = true) {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return useQuery({
    queryKey: ['connection-activity', org, days, tz],
    queryFn: ({ signal }) => api<ConnectionActivity>('GET', `/orgs/${org}/connection-activity${query({ days, tz })}`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: 30000,
  });
}
