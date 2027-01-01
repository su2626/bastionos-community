// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The demo's SFTP server: a small tree in memory that answers the file
// browser as the gateway does (docs/features/SSH-WEB-TERMINAL.md §3).
// Nothing is kept once the tab is closed.

import type { FileEntry } from '../lib/files';

interface Node {
  dir: boolean;
  size: number;
  mode: string;
  mtime: number;
  /** What the file holds; filler when only its size is known. */
  data?: Uint8Array<ArrayBuffer>[];
}

interface Running {
  id: number;
  path: string;
  upload: boolean;
  size: number;
  done: number;
  data: Uint8Array<ArrayBuffer>[];
}

export interface DemoFilesOptions {
  /** Milliseconds before an answer, and between two parts of a download. */
  delay: number;
  now?: number;
}

const PART = 64 * 1024;
const DAY = 86_400_000;
const MIB = 1024 * 1024;

const parent = (p: string) => p.slice(0, Math.max(1, p.lastIndexOf('/')));
const under = (p: string, dir: string) => p === dir || p.startsWith(dir === '/' ? '/' : `${dir}/`);

/** path, size (none for a folder), days since it changed, rights. */
type Seed = readonly [path: string, size: number | null, days: number, mode?: string];

const seeds = (home: string): Seed[] => [
  [`${home}/.bashrc`, 3526, 210],
  [`${home}/.ssh`, null, 94, 'drwx------'],
  [`${home}/backups`, null, 1],
  [`${home}/backups/app-2026-12-28.tar.gz`, 48.2 * MIB, 2],
  [`${home}/backups/app-2026-12-29.tar.gz`, 48.9 * MIB, 1],
  [`${home}/releases`, null, 6],
  [`${home}/releases/2.8.0`, null, 34],
  [`${home}/releases/2.8.0/app.jar`, 21.4 * MIB, 34],
  [`${home}/releases/2.8.1`, null, 6],
  [`${home}/releases/2.8.1/app.jar`, 21.6 * MIB, 6],
  [`${home}/releases/2.8.1/CHANGES.md`, 2140, 6],
  [`${home}/scripts`, null, 12],
  [`${home}/scripts/deploy.sh`, 1874, 12, '-rwxr-xr-x'],
  [`${home}/scripts/rollback.sh`, 962, 60, '-rwxr-xr-x'],
  [`${home}/README.md`, 1240, 41],
  [`${home}/architecture.png`, 412 * 1024, 41],
  [`${home}/deploy.yml`, 2318, 3],
  ['/etc/hostname', 11, 300],
  ['/etc/nginx', null, 20],
  ['/etc/nginx/nginx.conf', 1482, 20],
  ['/srv/www', null, 6],
  ['/srv/www/index.html', 6210, 6],
  ['/srv/www/assets', null, 6],
  ['/srv/www/assets/app.css', 38_400, 6],
  ['/srv/www/assets/app.js', 184_320, 6],
  ['/tmp', null, 0, 'drwxrwxrwt'],
  ['/var/log/nginx', null, 0],
  ['/var/log/nginx/access.log', 3.1 * MIB, 0],
  ['/var/log/nginx/error.log', 18_220, 0],
];

/** What the target's files refuse to an ordinary account. */
const READ_ONLY = ['/etc', '/var'];

export class DemoFiles {
  private readonly nodes = new Map<string, Node>();
  private readonly timers = new Set<ReturnType<typeof setTimeout>>();
  private running: Running | null = null;
  private static made = 0;
  private static readonly linked = new Map<string, DemoFiles>();
  /** By which another of these copies from this one. */
  readonly link = `demo-${String(++DemoFiles.made)}`;
  /** Transfers asked for and not begun: false once stopped. */
  private readonly starting = new Map<number, boolean>();

  constructor(
    readonly home: string,
    private readonly text: (m: unknown) => void,
    private readonly bytes: (b: ArrayBuffer) => void,
    private readonly o: DemoFilesOptions = { delay: 60 },
  ) {
    DemoFiles.linked.set(this.link, this);
    const now = o.now ?? Date.now();
    this.nodes.set('/', { dir: true, size: 4096, mode: 'drwxr-xr-x', mtime: now - 300 * DAY });
    for (const [path, size, days, mode] of seeds(home)) {
      this.reach(parent(path), now - 300 * DAY);
      this.nodes.set(path, { dir: size === null, size: Math.round(size ?? 4096), mode: mode ?? (size === null ? 'drwxr-xr-x' : '-rw-r--r--'), mtime: now - days * DAY - ((path.length * 37) % 600) * 60_000 });
    }
  }

  dispose() {
    DemoFiles.linked.delete(this.link);
    for (const x of this.timers) clearTimeout(x);
    this.timers.clear();
    this.running = null;
  }

  /** Takes a request of the page; false when it is not one. */
  request(m: Record<string, unknown>): boolean {
    const id = Number(m.id);
    const path = typeof m.path === 'string' ? m.path : '';
    switch (m.type) {
      case 'cancel':
        if (this.running?.id === id) this.stop('canceled');
        else if (this.starting.has(id)) this.starting.set(id, false);
        return true;
      case 'get':
        this.start(id, () => { this.get(id, path); });
        return true;
      case 'put':
        this.start(id, () => { this.put(id, path, Number(m.size)); });
        return true;
      case 'copy':
        this.start(id, () => { this.copy(id, path, String(m.link), String(m.source)); });
        return true;
      case 'list':
      case 'mkdir':
      case 'rename':
      case 'remove':
      case 'rmdir':
        this.later(() => {
          const error = this.change(m.type as string, path, typeof m.to === 'string' ? m.to : '');
          if (error) this.text({ type: 'result', id, ok: false, error });
          else this.text({ type: 'result', id, ok: true, ...(m.type === 'list' ? { path, entries: this.entries(path) } : {}) });
        });
        return true;
      default:
        return false;
    }
  }

  /** Content of the upload under way. */
  binary(b: Uint8Array) {
    const r = this.running;
    if (!r?.upload) return;
    r.data.push(b.slice());
    r.done += b.byteLength;
    if (r.done >= r.size) this.finish();
  }

  private start(id: number, fn: () => void) {
    this.starting.set(id, true);
    this.later(() => {
      const wanted = this.starting.get(id);
      this.starting.delete(id);
      if (wanted) fn();
      else this.text({ type: 'result', id, ok: false, error: 'canceled' });
    });
  }

  private later(fn: () => void) {
    const x = setTimeout(() => {
      this.timers.delete(x);
      fn();
    }, this.o.delay);
    this.timers.add(x);
  }

  private reach(path: string, mtime: number) {
    if (this.nodes.has(path)) return;
    this.reach(parent(path), mtime);
    this.nodes.set(path, { dir: true, size: 4096, mode: 'drwxr-xr-x', mtime });
  }

  private entries(path: string): FileEntry[] {
    return [...this.nodes]
      .filter(([p]) => p !== '/' && parent(p) === path)
      .map(([p, n]) => ({ name: p.slice(p.lastIndexOf('/') + 1), dir: n.dir, size: n.size, mode: n.mode, mtime: new Date(n.mtime).toISOString() }));
  }

  private closed(path: string): boolean {
    return READ_ONLY.some((d) => under(path, d)) || parent(path) === '/';
  }

  private change(type: string, path: string, to: string): string {
    const n = this.nodes.get(path);
    if (type === 'list') return !n?.dir ? 'not_found' : path.endsWith('/.ssh') ? 'denied' : '';
    if (type === 'mkdir') {
      if (n || !this.nodes.get(parent(path))?.dir) return 'failed';
      if (this.closed(path)) return 'denied';
      this.nodes.set(path, { dir: true, size: 4096, mode: 'drwxr-xr-x', mtime: Date.now() });
      return '';
    }
    if (!n) return 'not_found';
    if (this.closed(path)) return 'denied';
    if (type === 'rename') {
      if (this.nodes.has(to) || !this.nodes.get(parent(to))?.dir || under(to, path)) return 'failed';
      for (const [p, x] of [...this.nodes]) {
        if (!under(p, path)) continue;
        this.nodes.delete(p);
        this.nodes.set(to + p.slice(path.length), x);
      }
      return '';
    }
    if (n.dir !== (type === 'rmdir') || (n.dir && this.entries(path).length > 0)) return 'failed';
    this.nodes.delete(path);
    return '';
  }

  private get(id: number, path: string) {
    const n = this.nodes.get(path);
    if (this.running || !n || n.dir) {
      this.text({ type: 'result', id, ok: false, error: n ? 'failed' : 'not_found' });
      return;
    }
    const data = n.data ? new Uint8Array(n.size) : null;
    let at = 0;
    for (const d of n.data ?? []) {
      data?.set(d, at);
      at += d.byteLength;
    }
    const r: Running = { id, path, upload: false, size: n.size, done: 0, data: [] };
    this.running = r;
    this.text({ type: 'file', id, size: n.size });
    const step = () => {
      if (this.running !== r) return;
      // A few parts at a time: about 10 MiB a second in the demo.
      for (let i = 0; i < 10 && r.done < r.size; i++) {
        const b = data ? data.slice(r.done, r.done + PART) : new Uint8Array(Math.min(PART, r.size - r.done)).fill(0x2e);
        r.done += b.byteLength;
        this.bytes(b.buffer);
      }
      if (r.done >= r.size) this.finish();
      else this.later(step);
    };
    step();
  }

  /** A file of another server: nothing of it goes through the page. */
  private copy(id: number, path: string, link: string, source: string) {
    const from = DemoFiles.linked.get(link);
    const n = from?.nodes.get(source);
    const to = this.nodes.get(path);
    const error = !from ? 'no_link' : !n ? 'not_found' : n.dir || to === n || to?.dir || this.running ? 'failed' : this.closed(path) ? 'denied' : '';
    if (error || !n) {
      this.text({ type: 'result', id, ok: false, error });
      return;
    }
    const r: Running = { id, path, upload: true, size: n.size, done: 0, data: n.data ?? [] };
    this.running = r;
    this.text({ type: 'accept', id, size: n.size });
    const step = () => {
      if (this.running !== r) return;
      r.done = Math.min(r.size, r.done + 16 * PART);
      if (r.done >= r.size) {
        this.finish();
        return;
      }
      this.text({ type: 'progress', id, done: r.done });
      this.later(step);
    };
    this.later(step);
  }

  private put(id: number, path: string, size: number) {
    const n = this.nodes.get(path);
    const error = this.running || n?.dir ? 'failed' : !this.nodes.get(parent(path))?.dir ? 'not_found' : this.closed(path) ? 'denied' : '';
    if (error) {
      this.text({ type: 'result', id, ok: false, error });
      return;
    }
    this.running = { id, path, upload: true, size, done: 0, data: [] };
    this.text({ type: 'accept', id });
    if (size === 0) this.finish();
  }

  private finish() {
    const r = this.running;
    if (!r) return;
    this.running = null;
    if (r.upload) this.nodes.set(r.path, { dir: false, size: r.done, mode: '-rw-r--r--', mtime: Date.now(), data: r.data });
    this.text({ type: 'result', id: r.id, ok: true });
  }

  private stop(error: string) {
    const r = this.running;
    if (!r) return;
    this.running = null;
    this.text({ type: 'result', id: r.id, ok: false, error });
  }
}
