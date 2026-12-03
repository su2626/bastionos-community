// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Security alerts by SMS (ADR-0101), Enterprise Standard: the installation's
 * administrators choose a provider (Twilio, or any HTTPS gateway), the
 * recipients and what each receives. Alerts are read from the audit chain;
 * a cooldown and a daily limit keep a phone from being flooded, and no
 * message ever carries the text of a command.
 */

export type SmsAlerts = Schemas['SmsAlerts'];
export type SmsAlertsUpdate = Schemas['SmsAlertsUpdate'];
export type SmsProvider = Schemas['SmsProvider'];
export type SmsProviderKind = Schemas['SmsProviderKind'];
export type SmsTrigger = Schemas['SmsAlertTrigger'];
export type SmsRecipientInput = Schemas['SmsRecipientInput'];
export type SmsDelivery = Schemas['SmsDelivery'];
export type SmsAuth = NonNullable<SmsProvider['auth']>;

export const TRIGGERS: SmsTrigger[] = ['panic', 'command_alert', 'command_denied', 'session_terminated', 'login_failures', 'audit_export_failing'];
export const KINDS: SmsProviderKind[] = ['twilio', 'http'];
export const AUTHS: SmsAuth[] = ['bearer', 'header', 'basic', 'none'];
export const LANGUAGES: SmsAlerts['language'][] = ['fr', 'en', 'de', 'it'];
export const MAX_RECIPIENTS = 20;

/** A JSON body most gateways accept; the operator's documentation decides. */
export const JSON_TEMPLATE = '{"to": "{{to}}", "from": "{{from}}", "text": "{{message}}"}';
export const FORM_TEMPLATE = 'to={{to}}&from={{from}}&text={{message}}';

/** E.164, as the server checks it: "+", the country code, 7 to 15 digits. */
export function validPhone(p: string): boolean {
  return /^\+[1-9][0-9]{6,14}$/.test(p);
}

/** Turns what people type (spaces, dots, 00 prefix) into E.164 when it can. */
export function normalizePhone(p: string): string {
  let v = p.replace(/[\s().-]/g, '');
  if (v.startsWith('00')) v = `+${v.slice(2)}`;
  return v;
}

/** Mirrors the server's check of the gateway's URL (the server decides). */
export function validGatewayURL(v: string): boolean {
  try {
    const u = new URL(v);
    if (u.username || u.password || u.hash) return false;
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]');
  } catch {
    return false;
  }
}

/** Whether the provider, as typed, is complete enough to save. */
export function providerComplete(p: SmsProvider): boolean {
  if (p.kind === 'twilio') return /^AC[0-9a-fA-F]{32}$/.test(p.account ?? '') && (p.sender ?? '').trim() !== '';
  const tpl = p.template ?? '';
  if (!validGatewayURL(p.url ?? '') || !tpl.includes('{{message}}') || !tpl.includes('{{to}}')) return false;
  if (p.auth === 'header' && !(p.header ?? '').trim()) return false;
  if (p.auth === 'basic' && !(p.username ?? '').trim()) return false;
  return true;
}

/** Whether the provider needs a secret in OpenBao. */
export function needsSecret(p: SmsProvider | undefined): boolean {
  return p !== undefined && (p.kind === 'twilio' || p.auth !== 'none');
}

const key = ['sms-alerts'] as const;

export function useSmsAlerts(enabled = true) {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<SmsAlerts>('GET', '/sms-alerts', undefined, signal),
    enabled,
    refetchInterval: 30_000,
  });
}

export function useSmsDeliveries(enabled = true) {
  return useQuery({
    queryKey: [...key, 'deliveries'],
    queryFn: ({ signal }) => api<Schemas['SmsDeliveryList']>('GET', '/sms-alerts/deliveries?limit=100', undefined, signal),
    enabled,
    refetchInterval: 15_000,
  });
}

function useRefresh() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: key });
}

export function useUpdateSmsAlerts() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SmsAlertsUpdate) => api<SmsAlerts>('PATCH', '/sms-alerts', body),
    onSuccess: (st) => {
      qc.setQueryData(key, st);
    },
  });
}

export function useSetSmsSecret() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (secret: string) => api<undefined>('PUT', '/sms-alerts/secret', { secret }),
    onSettled: refresh,
  });
}

export function useTestSms() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (recipient: string) =>
      api<{ delivered: boolean; error?: string; provider_id?: string }>('POST', '/sms-alerts/test', { recipient_id: recipient }),
    onSettled: refresh,
  });
}
