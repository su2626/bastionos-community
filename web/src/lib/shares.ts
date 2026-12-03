// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

// Session sharing (ADR-0037). The user of an open SSH connection invites
// another member by username; the invitee observes, and types once the
// owner grants control and while their own access allows it. The invitee
// joins through a single-use ticket sent as the first message of the
// gateway's WebSocket ({"type":"join","ticket":…}).

export type Share = Schemas['Share'];
export type ShareMode = Schemas['ShareMode'];
export type Connection = Schemas['Connection'];

/** Longest validity of an invitation, in minutes. */
export const MAX_SHARE_MINUTES = 480;

/** The invitations to a connection; refreshed to show who is watching. */
export function useShares(org: string, connection: string) {
  return useQuery({
    queryKey: ['shares', org, connection],
    queryFn: ({ signal }) => api<Schemas['SharePage']>('GET', `/orgs/${org}/connections/${connection}/shares`, undefined, signal),
    enabled: org !== '' && connection !== '',
    refetchInterval: 5000,
  });
}

/** The invitations in force to the caller. */
export function useMyShares(org: string) {
  return useQuery({
    queryKey: ['my-shares', org],
    queryFn: ({ signal }) => api<Schemas['SharePage']>('GET', `/orgs/${org}/my-shares`, undefined, signal),
    enabled: org !== '',
    refetchInterval: 10000,
  });
}

/** The caller's own open connections, which they may share. */
export function useMyConnections(org: string) {
  return useQuery({
    queryKey: ['my-connections', org],
    queryFn: ({ signal }) => api<Schemas['ConnectionPage']>('GET', `/orgs/${org}/my-connections`, undefined, signal),
    enabled: org !== '',
    refetchInterval: 10000,
  });
}

/** Invites a member to a connection, then changes or revokes invitations. */
export function useShareActions(org: string, connection: string) {
  const client = useQueryClient();
  const done = () => client.invalidateQueries({ queryKey: ['shares', org, connection] });
  return {
    invite: useMutation({
      mutationFn: (b: { username: string; mode: ShareMode; expires_in_minutes: number }) =>
        api<Share>('POST', `/orgs/${org}/connections/${connection}/shares`, b),
      onSuccess: done,
    }),
    setMode: useMutation({
      mutationFn: ({ id, mode }: { id: string; mode: ShareMode }) => api<Share>('PATCH', `/orgs/${org}/shares/${id}`, { mode }),
      onSuccess: done,
    }),
    revoke: useMutation({
      mutationFn: (id: string) => api<Share>('POST', `/orgs/${org}/shares/${id}/revoke`),
      onSuccess: done,
    }),
  };
}

/** Asks for a ticket to join an invitation. */
export function createShareTicket(org: string, share: string): Promise<Schemas['ShareTicket']> {
  return api<Schemas['ShareTicket']>('POST', `/orgs/${org}/shares/${share}/tickets`);
}
