// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * E-mail (ADR-0157): the installation's SMTP relay, and each
 * organization's rules of who is told of what.
 */

export type SmtpSettings = Schemas['SmtpSettings'];
export type SmtpSettingsUpdate = Schemas['SmtpSettingsUpdate'];
export type NotificationRule = Schemas['NotificationRule'];
export type NotificationRules = Schemas['NotificationRules'];
export type NotificationRuleInput = Schemas['NotificationRuleInput'];
export type NotificationEvent = Schemas['NotificationEvent'];
export type MailOutboxItem = Schemas['MailOutboxItem'];

const smtpKey = ['installation', 'smtp'] as const;

export function useSmtpSettings() {
  return useQuery({
    queryKey: smtpKey,
    queryFn: ({ signal }) => api<SmtpSettings>('GET', '/installation/smtp', undefined, signal),
  });
}

export function useSetSmtpSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SmtpSettingsUpdate) => api<SmtpSettings>('PUT', '/installation/smtp', body),
    onSuccess: (st) => {
      qc.setQueryData(smtpKey, st);
    },
  });
}

export function useSendSmtpTest() {
  return useMutation({
    mutationFn: (to: string) => api<Schemas['SmtpTestResult']>('POST', '/installation/smtp/test', { to }),
  });
}

const rulesKey = (org: string) => ['orgs', org, 'notification-rules'] as const;

export function useNotificationRules(org: string) {
  return useQuery({
    queryKey: rulesKey(org),
    queryFn: ({ signal }) => api<NotificationRules>('GET', `/orgs/${org}/notification-rules`, undefined, signal),
  });
}

/** Saves several rules, one after the other, and says which ones the server refused. */
export function useSaveNotificationRules(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (rules: { event: NotificationEvent; body: NotificationRuleInput }[]) => {
      const failed: { event: NotificationEvent; error: unknown }[] = [];
      for (const { event, body } of rules) {
        try {
          await api<NotificationRule>('PUT', `/orgs/${org}/notification-rules/${event}`, body);
        } catch (error) {
          failed.push({ event, error });
        }
      }
      return failed;
    },
    // The page keeps what was typed until the stored rules are read again.
    onSettled: () => qc.invalidateQueries({ queryKey: rulesKey(org) }),
  });
}

export function useResetNotificationRule(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (event: NotificationEvent) => api<NotificationRule>('DELETE', `/orgs/${org}/notification-rules/${event}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey(org) }),
  });
}

export function useMailOutbox(org: string) {
  return useQuery({
    queryKey: ['orgs', org, 'mail-outbox'] as const,
    queryFn: ({ signal }) => api<{ items: MailOutboxItem[] }>('GET', `/orgs/${org}/mail-outbox`, undefined, signal),
    refetchInterval: 30_000,
  });
}

/** One plain address, as the server accepts it. */
export function validAddress(a: string): boolean {
  return a.length >= 3 && a.length <= 254 && /^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/.test(a);
}

/** The addresses typed one per line (or separated by commas or spaces). */
export function addressList(s: string): string[] {
  return s
    .split(/[\s,;]+/)
    .map((v) => v.trim().toLowerCase())
    .filter((v) => v !== '');
}
