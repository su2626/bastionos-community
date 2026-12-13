// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { api, type Schemas } from './http';
import type { Key } from './messages';
import { useSession } from './session';

// Live monitoring (ADR-0036). An administrator with sessions:monitor gives
// a reason and gets a single-use ticket; the console then opens the
// gateway's WebSocket (/terminal/ws) and asks to watch with it. The
// gateway sends what the connection shows, as it records it: a backlog,
// then the output that follows. Nothing typed here reaches the target.

export type MonitorTicket = Schemas['MonitorTicket'];

/** Longest reason the control plane accepts for a live view. */
export const MAX_MONITOR_REASON = 500;

/** Asks for a ticket to watch connection id of org, for reason. */
export function createMonitorTicket(org: string, id: string, reason: string): Promise<MonitorTicket> {
  return api<MonitorTicket>('POST', `/orgs/${org}/connections/${id}/monitor-tickets`, { reason });
}

/** A control message of the gateway, in a live view. */
export type LiveControl =
  | { type: 'ready' | 'channel'; channel?: number; cols?: number; rows?: number; access?: string; control_refused?: boolean }
  | { type: 'access'; access?: string; control_refused?: boolean }
  | { type: 'resize'; cols?: number; rows?: number }
  | { type: 'exit'; reason?: string }
  | { type: 'error'; code: string; message?: string };

export function parseLiveControl(data: string): LiveControl | null {
  try {
    const m = JSON.parse(data) as { type?: unknown; code?: unknown };
    if (m.type === 'ready' || m.type === 'channel' || m.type === 'resize' || m.type === 'access' || m.type === 'exit') return m as LiveControl;
    if (m.type === 'error' && typeof m.code === 'string') return m as LiveControl;
  } catch {
    // Not a control message.
  }
  return null;
}

const ENDS: Record<string, Key> = {
  connection_ended: 'live.end.connection',
  monitor_revoked: 'live.end.revoked',
  too_slow: 'live.end.slow',
  gateway_shutdown: 'live.end.shutdown',
  expired: 'live.end.expired',
  client_disconnected: 'live.end.left',
  share_revoked: 'share.end.revoked',
  share_expired: 'share.end.expired',
  access_revoked: 'share.end.access',
  monitor_unchecked: 'live.end.unchecked',
};

/** Message of the reason a live view ended for. */
export function liveEndKey(reason: string): Key {
  return ENDS[reason] ?? 'live.end.connection';
}

const REFUSALS: Record<string, Key> = {
  FORBIDDEN: 'live.err.forbidden',
  UNAUTHENTICATED: 'live.err.ticket',
  CONNECTION_ENDED: 'live.err.ended',
  CONNECTION_ELSEWHERE: 'live.err.elsewhere',
  CONNECTION_LOST: 'live.err.lost',
  NOT_FOUND: 'live.err.ended',
  SHARE_ENDED: 'share.err.ended',
  GUEST_NOT_ADMITTED: 'guest.notAdmitted',
};

/** Message of a refused live view. */
export function liveRefusalKey(code: string): Key {
  return REFUSALS[code] ?? 'term.err.unavailable';
}

/** A terminal dimension of the gateway, within what the console emulates. */
export function liveDim(n: number | undefined, fallback: number, max: number): number {
  if (!n || n < 1) return fallback;
  return Math.min(n, max);
}

/** Whether the session may watch connections live. */
export function useCanMonitor(): boolean {
  const { permissions } = useSession();
  return permissions.has('sessions:monitor') || permissions.has('installation:organizations:write');
}
