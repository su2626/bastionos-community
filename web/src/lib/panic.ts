// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Panic mode (ADR-0027, ADR-0046): targeted freezes of an organization, a
 * member or an asset; the full freeze of the installation, which makes the
 * console read-only until a quorum of key holders lifts it.
 */

export type Freeze = Schemas['PanicFreeze'];
export type PanicStatus = Schemas['PanicStatus'];
export type Quorum = Schemas['PanicQuorum'];
export type Progress = Schemas['PanicProgress'];
export type OpenBaoState = Schemas['PanicOpenBao'];
export type InstallationSettings = Schemas['InstallationSettings'];

/** How often the state is asked again: a freeze must show at once everywhere. */
const REFRESH = 15_000;

/** Whether the installation is frozen; every signed-in user may ask. */
export function usePanicStatus() {
  return useQuery({
    queryKey: ['panic', 'status'],
    queryFn: ({ signal }) => api<PanicStatus>('GET', '/panic', undefined, signal),
    refetchInterval: REFRESH,
    staleTime: 5_000,
  });
}

export function useFreezes(org: string, enabled: boolean) {
  return useQuery({
    queryKey: ['panic', 'freezes', org],
    queryFn: ({ signal }) => api<Schemas['PanicFreezeList']>('GET', `/orgs/${org}/freezes`, undefined, signal),
    enabled: enabled && org !== '',
    refetchInterval: REFRESH,
  });
}

export function useInstallationFreezes(enabled: boolean) {
  return useQuery({
    queryKey: ['panic', 'installation'],
    queryFn: ({ signal }) => api<Schemas['PanicFreezeList']>('GET', '/panic/freezes', undefined, signal),
    enabled,
  });
}

export function useQuorum(enabled: boolean) {
  return useQuery({
    queryKey: ['panic', 'quorum'],
    queryFn: ({ signal }) => api<Quorum>('GET', '/panic/quorum', undefined, signal),
    enabled,
    refetchInterval: REFRESH,
  });
}

function useInvalidate() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['panic'] });
}

export function useFreezeInstallation() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: Schemas['PanicFreezeRequest']) => api<Freeze>('POST', '/panic/freeze', body),
    onSuccess: invalidate,
  });
}

/** Sends one of OpenBao's own unseal keys (ADR-0047); the answer is the seal after it. */
export function useUnsealOpenBao() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (key: string) => api<OpenBaoState>('POST', '/panic/openbao/unseal', { key }),
    onSettled: invalidate,
  });
}

/** The installation settings (ADR-0047): the gateways' loss limit, sealing OpenBao. */
export function useInstallationSettings(enabled: boolean) {
  return useQuery({
    queryKey: ['panic', 'settings'],
    queryFn: ({ signal }) => api<InstallationSettings>('GET', '/installation/settings', undefined, signal),
    enabled,
  });
}

export function useSetInstallationSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Schemas['InstallationSettingsUpdate']) => api<InstallationSettings>('PUT', '/installation/settings', body),
    onSuccess: (st) => {
      qc.setQueryData(['panic', 'settings'], st);
      return qc.invalidateQueries({ queryKey: ['panic', 'status'] });
    },
  });
}

/** Bounds of the gateways' loss limit, in seconds; 0 never ends a connection. */
export const LOSS_LIMIT_MIN = 30;
export const LOSS_LIMIT_MAX = 86_400;

export function useCreateFreeze(org: string) {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: Schemas['FreezeRequest']) => api<Freeze>('POST', `/orgs/${org}/freezes`, body),
    onSuccess: invalidate,
  });
}

export function useLiftFreeze(org: string) {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['LiftRequest'] }) => api<Freeze>('POST', `/orgs/${org}/freezes/${id}/lift`, body),
    onSuccess: invalidate,
  });
}

export function useSetQuorum() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: Schemas['PanicQuorumRequest']) => api<Schemas['PanicQuorumChange']>('PUT', '/panic/quorum', body),
    onSuccess: invalidate,
  });
}

export function useGenerateKey() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (code: string) => api<Schemas['PanicKey']>('POST', '/panic/quorum/key', { code }),
    onSuccess: invalidate,
  });
}

export function usePresentKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Schemas['PanicPresentationRequest']) => api<Progress>('POST', '/panic/presentations', body),
    // A lift reopens the console: everything cached may have been refused.
    onSuccess: (p) => qc.invalidateQueries(p.done ? undefined : { queryKey: ['panic'] }),
  });
}

/** A code as typed, spaces ignored: six digits of the authenticator app, or a RADIUS token code (ADR-0102). */
export function cleanCode(s: string): string {
  return s.replace(/\s+/g, '');
}

export const CODE = /^[0-9A-Za-z]{6,32}$/;

/** Kept for the query string of the page's tabs. */
export const TABS = ['state', 'targeted', 'quorum'] as const;
export type Tab = (typeof TABS)[number];

export function tabOf(s: string | null): Tab {
  return (TABS as readonly string[]).includes(s ?? '') ? (s as Tab) : 'state';
}
