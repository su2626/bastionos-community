// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useModules } from './accessRequests';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Rotation schedules: premium Secrets Autopilot, served by its module
 * behind the core API (ADR-0075, ADR-0077). Each rotation runs as the
 * schedule's owner and is decided like a manual one. The page shows only
 * when the installation reaches the module; once the license no longer
 * entitles it, schedules and runs stay readable.
 */

export type ModuleState = Schemas['ModuleState'];
export type RotationSchedule = Schemas['RotationSchedule'];
export type RotationScheduleInput = Schemas['RotationScheduleInput'];
export type RotationScheduleAccount = Schemas['RotationScheduleAccount'];
export type RotationRun = Schemas['RotationRun'];
export type RotationRunStatus = Schemas['RotationRunStatus'];

export const RUN_STATUSES: readonly RotationRunStatus[] = ['pending', 'running', 'succeeded', 'failed', 'uncertain', 'refused'];

const PAGE = 50;

/**
 * Secrets Autopilot's state for the current organization: absent while
 * unknown, or when the installation does not reach the module.
 */
export function useSecretsAutopilot(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'secrets-autopilot');
  return m?.configured ? m : undefined;
}

/** The schedules, by name, 50 at a time. */
export function useSchedules(org: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['rotation-schedules', org, 'list'],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['RotationSchedulePage']>('GET', `/orgs/${org}/rotation-schedules${query({ limit: PAGE, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: enabled && org !== '',
  });
}

/** The accounts a schedule covers, by asset and username. */
export function useScheduleAccounts(org: string, id: string) {
  return useInfiniteQuery({
    queryKey: ['rotation-schedules', org, 'accounts', id],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['RotationScheduleAccountPage']>(
        'GET',
        `/orgs/${org}/rotation-schedules/${id}/accounts${query({ limit: PAGE, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: org !== '' && id !== '',
    refetchInterval: 30_000,
  });
}

/** Runs, newest first, of one schedule or all, filtered by status. */
export function useRuns(org: string, schedule: string, status: RotationRunStatus | '', enabled = true) {
  return useInfiniteQuery({
    queryKey: ['rotation-schedules', org, 'runs', schedule, status],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['RotationRunPage']>(
        'GET',
        `/orgs/${org}/rotation-runs${query({ schedule_id: schedule, status, limit: PAGE, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled: enabled && org !== '',
    // Rotations end on the gateways: the list follows without a reload.
    refetchInterval: 30_000,
  });
}

/** Saves, runs and deletes schedules; each answer refreshes the lists. */
export function useScheduleActions(org: string) {
  const qc = useQueryClient();
  const onSuccess = () => qc.invalidateQueries({ queryKey: ['rotation-schedules', org] });
  return {
    save: useMutation({
      mutationFn: ({ id, body }: { id?: string; body: RotationScheduleInput }) =>
        id
          ? api<RotationSchedule>('PUT', `/orgs/${org}/rotation-schedules/${id}`, body)
          : api<RotationSchedule>('POST', `/orgs/${org}/rotation-schedules`, body),
      onSuccess,
    }),
    run: useMutation({
      mutationFn: (id: string) => api<RotationSchedule>('POST', `/orgs/${org}/rotation-schedules/${id}/run`),
      onSuccess,
    }),
    remove: useMutation({
      mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/rotation-schedules/${id}`),
      onSuccess,
    }),
  };
}

/** A UTC window as local wording: "01:00–05:00 UTC", or undefined for any time. */
export function windowText(w: { start_hour: number; hours: number }): string | undefined {
  if (w.hours >= 24) return undefined;
  const pad = (h: number) => `${String(h % 24).padStart(2, '0')}:00`;
  return `${pad(w.start_hour)}–${pad(w.start_hour + w.hours)} UTC`;
}
