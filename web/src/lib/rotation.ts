// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { terminalURL } from './terminal';

// Manual password rotation (ADR-0070). The console asks the control plane
// to rotate the password of an account: it writes a new random password to
// the vault, pending, and answers with a ticket. The browser presents the
// ticket on the gateway's WebSocket, as for a terminal; the gateway signs
// in with the current password, changes it with passwd, checks the new
// one, and tells the browser the outcome. The browser never sees either
// password, nor anything the target prints.

export type AccountRotation = Schemas['AccountRotation'];
type AccountRotationList = Schemas['AccountRotationList'];
type AccountRotationStart = Schemas['AccountRotationStart'];

export type RotationOutcome = 'succeeded' | 'failed' | 'uncertain';

/** What the gateway tells the browser, in order. */
export type RotationEvent =
  | { kind: 'ready' }
  | { kind: 'outcome'; outcome: RotationOutcome; reason: string }
  | { kind: 'error'; code: string; message: string }
  | { kind: 'closed' };

export function useRotations(org: string, account: string) {
  return useQuery({
    queryKey: ['rotations', org, account],
    queryFn: ({ signal }) => api<AccountRotationList>('GET', `/orgs/${org}/accounts/${account}/rotations`, undefined, signal),
    enabled: org !== '' && account !== '',
  });
}

/**
 * Starts a rotation; with via, the secret is pushed through that
 * privileged account of the asset (ADR-0086), creating the account on the
 * target first when create is set.
 */
export function startRotation(org: string, account: string, push?: { via: string; create: boolean }): Promise<AccountRotationStart> {
  // Every field has a default on the server.
  const body: Partial<Schemas['AccountRotationRequest']> = push ? { via_account_id: push.via, create_account: push.create } : {};
  return api<AccountRotationStart>('POST', `/orgs/${org}/accounts/${account}/rotations`, body);
}

export function useResolveRotation(org: string, account: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, password }: { id: string; password: 'new' | 'old' }) =>
      api<AccountRotation>('POST', `/orgs/${org}/accounts/${account}/rotations/${id}/resolve`, { password }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rotations', org, account] }),
  });
}

/** Parses a control message of a rotation; null for anything else. */
export function parseRotationMessage(data: string): RotationEvent | null {
  let m: { type?: unknown; outcome?: unknown; reason?: unknown; code?: unknown; message?: unknown };
  try {
    m = JSON.parse(data) as typeof m;
  } catch {
    return null;
  }
  if (m.type === 'ready') return { kind: 'ready' };
  if (m.type === 'rotation' && (m.outcome === 'succeeded' || m.outcome === 'failed' || m.outcome === 'uncertain')) {
    return { kind: 'outcome', outcome: m.outcome, reason: typeof m.reason === 'string' ? m.reason : '' };
  }
  if (m.type === 'error' && typeof m.code === 'string') {
    return { kind: 'error', code: m.code, message: typeof m.message === 'string' ? m.message : '' };
  }
  return null;
}

/**
 * Opens the rotation of ticket on the gateway and reports what it says.
 * Returns a function that stops listening (the rotation goes on: the
 * gateway reports it to the control plane whatever the browser does).
 */
export function runRotation(ticket: string, on: (e: RotationEvent) => void, url: string = terminalURL()): () => void {
  const ws = new WebSocket(url);
  let done = false;
  ws.onopen = () => {
    ws.send(JSON.stringify({ type: 'start', ticket }));
  };
  ws.onmessage = (ev: MessageEvent) => {
    if (typeof ev.data !== 'string') return;
    const e = parseRotationMessage(ev.data);
    if (e) on(e);
  };
  ws.onclose = () => {
    if (!done) on({ kind: 'closed' });
    done = true;
  };
  return () => {
    done = true;
    ws.close();
  };
}
