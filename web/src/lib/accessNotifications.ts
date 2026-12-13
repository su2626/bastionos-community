// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Notification channels of access requests (premium ADR-0010): Slack,
 * Teams, e-mail or a signed webhook are told of requests to approve and of
 * access granted, denied or withdrawn. A message links to the request in
 * the console, where it is approved; it never approves by itself.
 */

export type NotificationChannel = Schemas['AccessNotificationChannel'];
export type NotificationChannelInput = Schemas['AccessNotificationChannelInput'];
export type NotificationEvent = Schemas['AccessNotificationEvent'];
export type NotificationKind = NotificationChannel['kind'];

export const KINDS: readonly NotificationKind[] = ['slack', 'teams', 'email', 'webhook'];
export const EVENTS: readonly NotificationEvent[] = ['pending', 'granted', 'denied', 'expired', 'revoked', 'ended', 'cancelled'];
export const DEFAULT_EVENTS: readonly NotificationEvent[] = ['pending', 'granted', 'denied'];

/** An https:// address, without credentials. */
export function validWebhook(s: string): boolean {
  try {
    const u = new URL(s);
    return u.protocol === 'https:' && u.hostname !== '' && u.username === '' && u.password === '';
  } catch {
    return false;
  }
}

/** A plain e-mail address. */
export function validEmail(s: string): boolean {
  return /^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/.test(s) && s.length <= 254;
}

/** Recipients typed one per line, or separated by commas or spaces. */
export function parseRecipients(s: string): string[] {
  return [...new Set(s.split(/[\s,;]+/).map((x) => x.trim()).filter((x) => x !== ''))];
}

export function useNotificationChannels(org: string, enabled = true) {
  return useQuery({
    queryKey: ['access-notification-channels', org],
    queryFn: ({ signal }) => api<Schemas['AccessNotificationChannelList']>('GET', `/orgs/${org}/access-notification-channels`, undefined, signal),
    enabled: enabled && org !== '',
  });
}

export function useSaveChannel(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id?: string; body: NotificationChannelInput }) =>
      id
        ? api<NotificationChannel>('PUT', `/orgs/${org}/access-notification-channels/${id}`, body)
        : api<NotificationChannel>('POST', `/orgs/${org}/access-notification-channels`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['access-notification-channels', org] }),
  });
}

export function useDeleteChannel(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/access-notification-channels/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['access-notification-channels', org] }),
  });
}

export function useTestChannel(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<Schemas['AccessNotificationTest']>('POST', `/orgs/${org}/access-notification-channels/${id}/test`),
    onSettled: () => qc.invalidateQueries({ queryKey: ['access-notification-channels', org] }),
  });
}
