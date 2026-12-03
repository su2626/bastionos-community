// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { ApiError, api, type Schemas } from './http';
import { parseControl, terminalURL } from './terminal';

// Ad hoc commands (ADR-0035). The console records a run (one command, up to
// 500 SSH accounts): the control plane decides each target now and says
// which are refused. For the others, it asks for tickets of mode exec a few
// at a time (they live 30 seconds) and opens one WebSocket per target on
// the gateway, which runs the run's command, never one the browser sends,
// and streams its output, then its exit status.

export type AdhocRun = Schemas['AdhocRun'];
export type AdhocTarget = Schemas['AdhocTarget'];
export type AdhocRunPage = Schemas['AdhocRunPage'];
type AdhocTicketList = Schemas['AdhocTicketList'];

export const MAX_TARGETS = 500;
export const MAX_COMMAND = 4096;
/** Commands running at once: each one is a connection to a target. */
export const PARALLEL = 10;
/** What is kept of each target's output, in characters. */
export const MAX_OUTPUT = 64 * 1024;

export function createRun(org: string, command: string, accountIds: string[]): Promise<AdhocRun> {
  return api<AdhocRun>('POST', `/orgs/${org}/adhoc-runs`, { command, account_ids: accountIds });
}

export function runTickets(org: string, run: string, accountIds: string[]): Promise<AdhocTicketList> {
  return api<AdhocTicketList>('POST', `/orgs/${org}/adhoc-runs/${run}/tickets`, { account_ids: accountIds });
}

/** The caller's runs, or every run with sessions:read; newest first. */
export function useAdhocRuns(org: string, cursor: string) {
  const q = cursor ? `?limit=20&cursor=${encodeURIComponent(cursor)}` : '?limit=20';
  return useQuery({
    queryKey: ['adhoc-runs', org, cursor],
    queryFn: ({ signal }) => api<AdhocRunPage>('GET', `/orgs/${org}/adhoc-runs${q}`, undefined, signal),
    enabled: org !== '',
  });
}

export function useAdhocRun(org: string, id: string) {
  return useQuery({
    queryKey: ['adhoc-run', org, id],
    queryFn: ({ signal }) => api<AdhocRun>('GET', `/orgs/${org}/adhoc-runs/${id}`, undefined, signal),
    enabled: org !== '' && id !== '',
  });
}

/** Whether a command can be sent: not blank, at most 4,096 bytes, no NUL. */
export function validCommand(command: string): boolean {
  return command.trim() !== '' && new TextEncoder().encode(command).length <= MAX_COMMAND && !command.includes('\0');
}

// Escape sequences: CSI, OSC (ended by BEL or ST), and two-byte ones.
// eslint-disable-next-line no-control-regex
const ESCAPES = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;
// eslint-disable-next-line no-control-regex
const CONTROLS = /[\x00-\x08\x0b-\x1f\x7f]/g;

/** Output as plain text: escape sequences and control characters removed, line ends as \n. */
export function plainText(s: string): string {
  return s.replace(ESCAPES, '').replace(/\r\n?/g, '\n').replace(CONTROLS, '');
}

/** What became of a target in this browser. */
export type TargetState =
  | { kind: 'refused'; reason: string; policy?: string | undefined }
  | { kind: 'waiting' }
  | { kind: 'running'; connection?: string | undefined }
  | { kind: 'done'; status?: number | undefined; reason: string; connection?: string | undefined }
  | { kind: 'error'; code: string; message?: string | undefined; connection?: string | undefined }
  | { kind: 'skipped' }
  | { kind: 'stopped' };

export interface TargetRun {
  account: string;
  asset: string;
  username: string;
  state: TargetState;
  output: string;
  truncated: boolean;
}

/** The first state of each target of a run, as the control plane decided it. */
export function initialTargets(run: AdhocRun): TargetRun[] {
  return (run.targets ?? []).map((t) => ({
    account: t.account_id,
    asset: t.asset_name,
    username: t.account_username,
    state: t.refused ? { kind: 'refused', reason: t.refused, policy: t.policy_name } : { kind: 'waiting' },
    output: '',
    truncated: false,
  }));
}

export interface Runner {
  /** Ends what is running and starts nothing more. */
  stop: () => void;
  /** Settles once every target has ended. */
  done: Promise<void>;
}

interface Socket {
  binaryType: string;
  readyState: number;
  onopen: (() => void) | null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null;
  onclose: (() => void) | null;
  send: (data: string) => void;
  close: () => void;
}

/**
 * Runs the targets of run that may still be opened, PARALLEL at a time:
 * tickets are asked for only when a place is free, so that none expires
 * waiting. update is called with the account and a change of its target.
 */
export function startRun(
  org: string,
  run: AdhocRun,
  update: (account: string, change: (t: TargetRun) => TargetRun) => void,
  deps: { tickets?: typeof runTickets; socket?: (url: string) => Socket } = {},
): Runner {
  const tickets = deps.tickets ?? runTickets;
  const socket = deps.socket ?? ((url: string) => new WebSocket(url) as unknown as Socket);
  const queue = (run.targets ?? []).filter((t) => !t.refused).map((t) => t.account_id);
  const open = new Set<Socket>();
  // An object: the closures change it, which narrowing would not see.
  const state = { stopped: false };
  const stopped = () => state.stopped;
  let wake: () => void = () => undefined;
  const append = (account: string, text: string) => {
    update(account, (t) => {
      if (t.truncated) return t;
      const output = t.output + text;
      return output.length > MAX_OUTPUT ? { ...t, output: output.slice(0, MAX_OUTPUT), truncated: true } : { ...t, output };
    });
  };
  const launch = (account: string, ticket: string) =>
    new Promise<void>((resolve) => {
      const ws = socket(terminalURL());
      open.add(ws);
      ws.binaryType = 'arraybuffer';
      const decoder = new TextDecoder();
      let connection: string | undefined;
      let ended = false;
      const end = (state: TargetState) => {
        if (!ended) update(account, (t) => ({ ...t, state }));
        ended = true;
      };
      ws.onopen = () => {
        ws.send(JSON.stringify({ type: 'start', ticket }));
      };
      ws.onmessage = (ev) => {
        if (typeof ev.data !== 'string') {
          append(account, plainText(decoder.decode(new Uint8Array(ev.data), { stream: true })));
          return;
        }
        const m = parseControl(ev.data);
        if (!m) return;
        if (m.type === 'ready') {
          connection = m.connection;
          update(account, (t) => ({ ...t, state: { kind: 'running', connection } }));
        } else if (m.type === 'exit') {
          end({ kind: 'done', status: m.status, reason: m.reason ?? 'command_ended', connection });
        } else {
          end({ kind: 'error', code: m.code, message: m.message, connection });
        }
      };
      ws.onclose = () => {
        open.delete(ws);
        end(state.stopped ? { kind: 'stopped' } : { kind: 'error', code: 'UNAVAILABLE', connection });
        resolve();
      };
    });
  const done = (async () => {
    let active = 0;
    while (!stopped() && (queue.length > 0 || active > 0)) {
      if (queue.length > 0 && active < PARALLEL) {
        const batch = queue.splice(0, PARALLEL - active);
        let got: AdhocTicketList;
        try {
          got = await tickets(org, run.id, batch);
        } catch (e) {
          const code = e instanceof ApiError ? e.code : 'UNAVAILABLE';
          for (const a of batch) update(a, (t) => ({ ...t, state: { kind: 'error', code } }));
          continue;
        }
        if (stopped()) break;
        const byAccount = new Map(got.items.map((k) => [k.account_id, k.ticket]));
        for (const a of batch) {
          const ticket = byAccount.get(a);
          if (!ticket) {
            // Opened elsewhere, or refused since: the run's page tells.
            update(a, (t) => ({ ...t, state: { kind: 'skipped' } }));
            continue;
          }
          active++;
          void launch(a, ticket).then(() => {
            active--;
            wake();
          });
        }
        continue;
      }
      await new Promise<void>((resolve) => {
        wake = resolve;
      });
    }
    for (const a of queue) update(a, (t) => ({ ...t, state: { kind: 'stopped' } }));
    queue.length = 0;
  })();
  return {
    stop: () => {
      state.stopped = true;
      for (const ws of open) ws.close();
      wake();
    },
    done,
  };
}

/** Counts of a run's targets in this browser, for its summary line. */
export function tally(targets: TargetRun[]) {
  let ok = 0;
  let failed = 0;
  let refused = 0;
  let pending = 0;
  for (const t of targets) {
    switch (t.state.kind) {
      case 'done':
        if (t.state.status === 0) ok++;
        else failed++;
        break;
      case 'refused':
        refused++;
        break;
      case 'waiting':
      case 'running':
        pending++;
        break;
      default:
        failed++;
    }
  }
  return { ok, failed, refused, pending };
}

/** The accounts that may run a command (connect) on the assets of a node, at any depth; '' is every asset. */
export function accountsUnder(t: Schemas['MyTargets'], node: string, filter: string): string[] {
  const q = filter.trim().toLowerCase();
  const inside = new Set<string>([node]);
  if (node !== '') {
    let grew = true;
    while (grew) {
      grew = false;
      for (const n of t.nodes) {
        if (n.parent_id && inside.has(n.parent_id) && !inside.has(n.id)) {
          inside.add(n.id);
          grew = true;
        }
      }
    }
  }
  return t.assets
    .filter((a) => node === '' || (a.node_id !== undefined && inside.has(a.node_id)))
    .filter((a) => !q || a.name.toLowerCase().includes(q) || a.address.toLowerCase().includes(q))
    .flatMap((a) => a.accounts.filter((c) => c.actions.includes('connect')).map((c) => c.id));
}
