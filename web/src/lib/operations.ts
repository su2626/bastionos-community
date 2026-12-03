// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useModules } from './accessRequests';
import { api, query, type Schemas } from './http';
import { useSession } from './session';

/*
 * Operations & HA: premium module served behind the core API (premium
 * ADR-0006, core ADR-0080). It reads the installation's state once a
 * minute and keeps incidents with a start and an end; a recovery drill
 * measures detection and recovery against an objective while an operator
 * makes something fail. The module changes nothing itself. The page shows
 * only when the installation reaches the module; once the license no
 * longer entitles it, everything stays readable and a drill still ends.
 */

export type ModuleState = Schemas['ModuleState'];
export type OperationsOverview = Schemas['OperationsOverview'];
export type OperationsState = Schemas['OperationsState'];
export type OrgState = Schemas['OperationsOrgState'];
export type Incident = Schemas['OperationsIncident'];
export type IncidentKind = Schemas['OperationsIncidentKind'];
export type Drill = Schemas['OperationsDrill'];
export type DrillInput = Schemas['OperationsDrillInput'];
export type DrillEnd = Schemas['OperationsDrillEnd'];
export type Scenario = Schemas['OperationsDrillScenario'];

export const SCENARIOS: readonly Scenario[] = ['gateway_loss', 'control_plane_loss', 'database_failover', 'vault_loss', 'site_link_loss', 'restore'];
export const INCIDENT_KINDS: readonly IncidentKind[] = [
  'control_plane_unreachable',
  'dependency_failed',
  'version_skew',
  'gateway_silent',
  'connector_unseen',
  'relay_unlinked',
  'relay_key_mismatch',
  'audit_export_failing',
  'audit_export_backlog',
  'checkpoint_late',
  'directory_failing',
  'license_expiring',
  'license_degraded',
  'installation_frozen',
  'organization_frozen',
];

/** The recovery objective, in minutes, as the API bounds it (60 s to 24 h). */
export const OBJECTIVE_MIN = 1;
export const OBJECTIVE_MAX = 1440;

/** Where the diagnostics bundle is downloaded from: the session cookie suffices for a GET. */
export const DIAGNOSTICS_URL = '/api/v1/system/operations/diagnostics';

/** Operations & HA's state: absent while unknown, or when the installation does not reach the module. */
export function useOperations(): ModuleState | undefined {
  const { org } = useSession();
  const modules = useModules(org?.id ?? '');
  const m = modules.data?.items.find((x) => x.id === 'operations-ha');
  return m?.configured ? m : undefined;
}

/** The last state the module read, the open incidents and the running drill. */
export function useOverview(enabled = true) {
  return useQuery({
    queryKey: ['operations', 'overview'],
    queryFn: ({ signal }) => api<OperationsOverview>('GET', '/system/operations/overview', undefined, signal),
    enabled,
    refetchInterval: (q) => (q.state.data?.running_drill ? 5_000 : 30_000),
  });
}

export interface IncidentQuery {
  status: 'open' | 'closed';
  kind: IncidentKind | '';
}

/** The incidents, newest first, filtered on the server. */
export function useIncidents(f: IncidentQuery, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['operations', 'incidents', f.status, f.kind],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['OperationsIncidentPage']>(
        'GET',
        `/system/operations/incidents${query({ status: f.status, kind: f.kind, limit: 50, cursor: pageParam })}`,
        undefined,
        signal,
      ),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
    enabled,
    refetchInterval: 30_000,
  });
}

/** The drills, newest first; a running one is followed without a reload. */
export function useDrills(enabled = true) {
  return useInfiniteQuery({
    queryKey: ['operations', 'drills'],
    queryFn: ({ signal, pageParam }) =>
      api<Schemas['OperationsDrillPage']>('GET', `/system/operations/drills${query({ limit: 20, cursor: pageParam })}`, undefined, signal),
    initialPageParam: '',
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled,
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.items.some((d) => d.status === 'running')) ? 5_000 : 60_000),
  });
}

/** Starts and ends drills. */
export function useDrillActions() {
  const qc = useQueryClient();
  const onSettled = () => qc.invalidateQueries({ queryKey: ['operations'] });
  return {
    start: useMutation({
      mutationFn: (body: DrillInput) => api<Drill>('POST', '/system/operations/drills', body),
      onSettled,
    }),
    end: useMutation({
      mutationFn: ({ id, ...body }: DrillEnd & { id: string }) => api<Drill>('POST', `/system/operations/drills/${id}/end`, body),
      onSettled,
    }),
  };
}

/** What an organization's links and directories amount to, for one line of a table. */
export interface OrgSummary {
  connectors: number;
  connectorsSeen: number;
  relays: number;
  relaysLinked: number;
  directories: number;
  directoriesFailing: number;
}

/** A connector counts as seen when a gateway saw it in the last 5 minutes. */
const SEEN_WITHIN = 5 * 60 * 1000;

export function summarize(o: OrgState, at: number): OrgSummary {
  const recent = (s: string | undefined) => s !== undefined && at - new Date(s).getTime() <= SEEN_WITHIN;
  return {
    connectors: o.connectors.filter((c) => c.status === 'active').length,
    connectorsSeen: o.connectors.filter((c) => c.status === 'active' && recent(c.seen_at)).length,
    relays: o.relays.filter((r) => r.status === 'active').length,
    relaysLinked: o.relays.filter((r) => r.status === 'active' && r.links > 0).length,
    directories: o.directories.filter((d) => d.status === 'active').length,
    directoriesFailing: o.directories.filter((d) => failing(d.last_run_at, d.last_success_at)).length,
  };
}

/** A directory whose last run is later than its last success is failing. */
export function failing(lastRun: string | undefined, lastSuccess: string | undefined): boolean {
  if (!lastRun) return false;
  return !lastSuccess || new Date(lastRun).getTime() > new Date(lastSuccess).getTime();
}

/** A duration in seconds, in the largest units that keep it short. */
export function durationText(s: number, day: string): string {
  if (s < 60) return `${String(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 === 0 ? `${String(m)} min` : `${String(m)} min ${String(s % 60)} s`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 === 0 ? `${String(h)} h` : `${String(h)} h ${String(m % 60)} min`;
  return `${String(Math.floor(h / 24))} ${day}`;
}
