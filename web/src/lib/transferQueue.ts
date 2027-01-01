// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { FileOpError, type FileErrorCode } from './files';
import type { JobProgress } from './fileJobs';
import type { Key } from './messages';

/** What the user is told of each failure. */
export const FILE_ERRORS: Record<FileErrorCode, Key> = {
  denied: 'files.err.denied',
  not_found: 'files.err.notFound',
  canceled: 'files.err.canceled',
  local: 'files.err.local',
  no_link: 'files.err.noLink',
  changed: 'files.err.changed',
  not_safe: 'files.err.notSafe',
  failed: 'files.err.failed',
  closed: 'files.err.closed',
};

/** A transfer of the file browser, waiting, under way or over. */
export interface Transfer {
  readonly key: number;
  readonly way: 'up' | 'down';
  readonly name: string;
  readonly dir: boolean;
  /** Where it goes, for people. */
  readonly to: string;
  /** It needs the session of the asset on the left. */
  readonly peer?: boolean | undefined;
  readonly state: 'waiting' | 'running' | 'done' | 'error';
  /** Files it is made of; 0 while a folder has not been read. */
  readonly files: number;
  readonly done: number;
  readonly total: number;
  /** Bytes a second, lately. */
  readonly rate: number;
  /** Stopping now leaves a file of the server incomplete. */
  readonly inPlace?: boolean;
  readonly error?: FileErrorCode;
  /** What failed inside a folder. */
  readonly failed: readonly string[];
}

/** What a transfer does; it returns what failed inside a folder. */
export type Work = (signal: AbortSignal, progress: (p: JobProgress) => void) => Promise<string[]>;

export interface NewTransfer {
  way: 'up' | 'down';
  name: string;
  dir: boolean;
  to: string;
  peer?: boolean;
  size: number;
  work: Work;
}

/** Between two updates of a progress on screen. */
const SHOW_EVERY = 120;
/** Over how long a rate is measured. */
const RATE_OVER = 1000;

/** The transfers of a file browser: one at a time, the oldest first. The list shows the latest first. */
export class TransferQueue {
  private items: readonly Transfer[] = [];
  private readonly works = new Map<number, Work>();
  private readonly listeners = new Set<() => void>();
  private running: { key: number; abort: AbortController } | null = null;
  private seq = 0;

  readonly subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => { this.listeners.delete(fn); };
  };

  readonly snapshot = () => this.items;

  /** Whether a transfer still needs the session of the asset on the left. */
  readonly peerBusy = () => this.items.some((x) => x.peer && (x.state === 'waiting' || x.state === 'running'));

  private put(items: readonly Transfer[]) {
    this.items = items;
    for (const fn of this.listeners) fn();
  }

  private change(key: number, fn: (x: Transfer) => Transfer) {
    this.put(this.items.map((x) => (x.key === key ? fn(x) : x)));
  }

  add({ work, size, ...x }: NewTransfer) {
    const key = ++this.seq;
    this.works.set(key, work);
    this.put([{ ...x, key, state: 'waiting', files: x.dir ? 0 : 1, done: 0, total: size, rate: 0, failed: [] }, ...this.items]);
    void this.pump();
  }

  /** Stops a transfer; one that waits never starts. */
  stop(key: number) {
    if (this.running?.key === key) this.running.abort.abort();
    else this.change(key, (x) => (x.state === 'waiting' ? { ...x, state: 'error', error: 'canceled' } : x));
  }

  /** Puts a transfer that failed back in the queue, from its start. */
  again(key: number) {
    const x = this.items.find((y) => y.key === key);
    if (!x || x.state === 'waiting' || x.state === 'running') return;
    const { way, name, dir, to, peer, files, total } = x;
    this.put([{ key, way, name, dir, to, peer, files, total, state: 'waiting', done: 0, rate: 0, failed: [] }, ...this.items.filter((y) => y.key !== key)]);
    void this.pump();
  }

  /** Takes the finished ones off the list. */
  clear() {
    const keep = this.items.filter((x) => x.state === 'waiting' || x.state === 'running');
    for (const k of this.works.keys()) if (!keep.some((x) => x.key === k)) this.works.delete(k);
    this.put(keep);
  }

  /** Stops everything: the browser is going away. */
  dispose() {
    this.put(this.items.map((x) => (x.state === 'waiting' ? { ...x, state: 'error', error: 'closed' } : x)));
    this.running?.abort.abort();
  }

  private async pump() {
    if (this.running) return;
    const next = [...this.items].reverse().find((x) => x.state === 'waiting');
    const work = next && this.works.get(next.key);
    if (!next || !work) return;
    const { key } = next;
    const abort = new AbortController();
    this.running = { key, abort };
    this.change(key, (x) => ({ ...x, state: 'running' }));
    let latest: JobProgress | null = null;
    let shown = 0;
    let mark = { at: Date.now(), done: 0 };
    let rate = 0;
    try {
      const failed = await work(abort.signal, (p) => {
        const told = latest?.inPlace === p.inPlace;
        latest = p;
        const now = Date.now();
        if (now - mark.at >= RATE_OVER) {
          const last = ((p.done - mark.done) * 1000) / (now - mark.at);
          rate = rate === 0 ? last : rate * 0.6 + last * 0.4;
          mark = { at: now, done: p.done };
        }
        if (told && now - shown < SHOW_EVERY) return;
        shown = now;
        this.change(key, (x) => ({ ...x, ...p, rate }));
      });
      this.change(key, (x) => ({ ...x, ...latest, state: failed.length > 0 ? 'error' : 'done', failed, rate: 0 }));
    } catch (e) {
      this.change(key, (x) => ({ ...x, ...latest, state: 'error', error: e instanceof FileOpError ? e.code : 'failed', rate: 0 }));
    }
    this.running = null;
    void this.pump();
  }
}

/** Seconds as « 45 s » or « 3 min 05 s », hours past sixty minutes. */
export function duration(seconds: number): string {
  const s = Math.max(1, Math.ceil(seconds));
  if (s < 60) return `${String(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${String(m)} min ${String(s % 60).padStart(2, '0')} s`;
  return `${String(Math.floor(m / 60))} h ${String(m % 60).padStart(2, '0')}`;
}
