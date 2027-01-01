// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * Files in the browser (EP-SSH-03): the protocol of the gateway's file
 * browser, over the web terminal's WebSocket, once the ticket (mode sftp)
 * is redeemed and "ready" received. One transfer at a time, and beside it
 * one other request at a time: folders are read while a file goes
 * through. Each ends with a result. The gateway checks and reports every operation as for an SFTP
 * client (docs/features/SSH-WEB-TERMINAL.md §2).
 */

export interface FileEntry {
  name: string;
  dir: boolean;
  link?: boolean;
  size: number;
  mode: string;
  mtime: string;
}

export interface Listing {
  path: string;
  entries: FileEntry[];
  truncated: boolean;
}

/** Why an operation failed: refused by the access policies, missing, stopped by the user, refused by this computer, the other asset's session out of reach, or any other failure. */
export type FileErrorCode = 'denied' | 'not_found' | 'canceled' | 'local' | 'no_link' | 'changed' | 'not_safe' | 'failed' | 'closed';

export class FileOpError extends Error {
  constructor(readonly code: FileErrorCode) {
    super(code);
    this.name = 'FileOpError';
  }
}

/** An answer of the gateway to a request. */
interface Answer {
  type: 'result' | 'file' | 'accept' | 'progress';
  id: number;
  ok?: boolean;
  error?: string;
  path?: string;
  size?: number;
  entries?: FileEntry[];
  truncated?: boolean;
  in_place?: boolean;
  done?: number;
}

export function parseAnswer(data: string): Answer | null {
  try {
    const m = JSON.parse(data) as Partial<Answer>;
    if ((m.type === 'result' || m.type === 'file' || m.type === 'accept' || m.type === 'progress') && typeof m.id === 'number') return m as Answer;
  } catch {
    // Not an answer.
  }
  return null;
}

/** The size of the chunks sent for an upload. */
export const CHUNK = 256 * 1024;
/** Uploads wait while the socket holds more than this. */
const HIGH_WATER = 4 * 1024 * 1024;

export type Progress = (done: number, total: number) => void;

interface Pending {
  id: number;
  onAnswer: (a: Answer) => void;
  onData?: (b: ArrayBuffer) => void;
  fail: (e: FileOpError) => void;
}

function errorOf(a: Answer): FileOpError {
  const c = a.error;
  return new FileOpError(c === 'denied' || c === 'not_found' || c === 'canceled' || c === 'no_link' || c === 'changed' || c === 'not_safe' ? c : 'failed');
}

/** What runs one after the other: the transfers, and every other request. */
type Lane = 'transfer' | 'request';

/** Where the content of a download goes, chunk after chunk. */
export type Sink = (b: ArrayBuffer) => void;

/** The browser's side of the file protocol, on a socket that is ready. */
export class FileChannel {
  private next = 1;
  private readonly waiting = new Map<number, Pending>();
  /** The download that takes the binary messages. */
  private receiving: Pending | null = null;
  private readonly chains: Record<Lane, Promise<unknown>> = { transfer: Promise.resolve(), request: Promise.resolve() };
  private closed = false;

  constructor(
    private readonly sendText: (s: string) => void,
    private readonly sendBinary: (b: ArrayBuffer) => void,
    private readonly buffered: () => number,
    /** By which another channel copies from this one: a secret of the gateway. */
    private readonly link = '',
  ) {}

  /** A text message of the gateway; false when it is not an answer. */
  text(data: string): boolean {
    const a = parseAnswer(data);
    if (!a) return false;
    this.waiting.get(a.id)?.onAnswer(a);
    return true;
  }

  /** A binary message of the gateway: content of a file being downloaded. */
  binary(b: ArrayBuffer) {
    this.receiving?.onData?.(b);
  }

  /** The socket ended: what waits fails. */
  close() {
    this.closed = true;
    for (const p of this.waiting.values()) p.fail(new FileOpError('closed'));
    this.waiting.clear();
    this.receiving = null;
  }

  /** Runs op after the operations of its lane before it. */
  private run<T>(lane: Lane, op: (id: number) => Promise<T>): Promise<T> {
    const p = this.chains[lane].then(() => {
      if (this.closed) throw new FileOpError('closed');
      return op(this.next++);
    });
    this.chains[lane] = p.catch(() => undefined);
    return p;
  }

  /** Sends req and waits for answers until handle resolves or rejects. */
  private request<T>(
    lane: Lane,
    req: Record<string, unknown>,
    handle: (a: Answer, resolve: (v: T) => void, reject: (e: FileOpError) => void) => void,
    { signal, onData }: { signal?: AbortSignal | undefined; onData?: Sink } = {},
  ): Promise<T> {
    return this.run(
      lane,
      (id) =>
        new Promise<T>((resolve, reject) => {
          if (signal?.aborted) {
            reject(new FileOpError('canceled'));
            return;
          }
          // The gateway answers a cancel by ending the request.
          const cancel = () => { this.sendText(JSON.stringify({ type: 'cancel', id })); };
          const over = () => {
            this.waiting.delete(id);
            if (this.receiving === p) this.receiving = null;
            signal?.removeEventListener('abort', cancel);
          };
          const p: Pending = {
            id,
            onAnswer: (a) => {
              handle(a, (v) => { over(); resolve(v); }, (e) => { over(); reject(e); });
            },
            fail: (e) => { over(); reject(e); },
            ...(onData ? { onData } : {}),
          };
          this.waiting.set(id, p);
          if (onData) this.receiving = p;
          this.sendText(JSON.stringify({ ...req, id }));
          signal?.addEventListener('abort', cancel);
        }),
    );
  }

  private simple(req: Record<string, unknown>): Promise<void> {
    return this.request<undefined>('request', req, (a, resolve, reject) => {
      if (a.type !== 'result') return;
      if (a.ok) resolve(undefined);
      else reject(errorOf(a));
    });
  }

  list(path: string): Promise<Listing> {
    return this.request<Listing>('request', { type: 'list', path }, (a, resolve, reject) => {
      if (a.type !== 'result') return;
      if (a.ok) resolve({ path: a.path ?? path, entries: a.entries ?? [], truncated: a.truncated ?? false });
      else reject(errorOf(a));
    });
  }

  mkdir(path: string) {
    return this.simple({ type: 'mkdir', path });
  }

  remove(path: string, dir: boolean) {
    return this.simple({ type: dir ? 'rmdir' : 'remove', path });
  }

  rename(path: string, to: string) {
    return this.simple({ type: 'rename', path, to });
  }

  /** Downloads path into sink; it resolves once the whole file came. */
  get(path: string, sink: Sink, { progress, signal }: { progress?: Progress; signal?: AbortSignal } = {}): Promise<void> {
    let total = 0;
    let got = 0;
    return this.request<undefined>(
      'transfer',
      { type: 'get', path },
      (a, resolve, reject) => {
        if (a.type === 'file') {
          total = a.size ?? 0;
          progress?.(0, total);
          return;
        }
        if (a.type !== 'result') return;
        if (a.ok) resolve(undefined);
        else reject(errorOf(a));
      },
      {
        signal,
        onData: (b) => {
          sink(b);
          got += b.byteLength;
          progress?.(got, total);
        },
      },
    );
  }

  /**
   * Uploads file to path, replacing what is there once it is whole. Where
   * the server does not allow that, onInPlace is called: what is there is
   * overwritten as the file goes, and stopping leaves it incomplete.
   */
  put(path: string, file: Blob, { progress, signal, onInPlace }: { progress?: Progress; signal?: AbortSignal; onInPlace?: () => void } = {}): Promise<void> {
    // Nothing is sent once the request is over, or stopped by either side.
    const stop = new AbortController();
    let unreadable = false;
    const p = this.request<undefined>(
      'transfer',
      { type: 'put', path, size: file.size },
      (a, resolve, reject) => {
        if (a.type === 'accept') {
          if (a.in_place) onInPlace?.();
          this.stream(file, progress, signal ? AbortSignal.any([signal, stop.signal]) : stop.signal).catch(() => {
            // The file went away or changed on this computer: the gateway
            // must not wait for the rest.
            unreadable = true;
            this.sendText(JSON.stringify({ type: 'cancel', id: a.id }));
          });
          return;
        }
        if (a.type !== 'result') return;
        if (a.ok) resolve(undefined);
        else reject(unreadable ? new FileOpError('failed') : errorOf(a));
      },
      { signal },
    );
    return p.finally(() => { stop.abort(); });
  }

  /**
   * Copies the file source of from to path: the gateway reads it on one
   * asset and writes it on the other, nothing comes through the browser.
   * What is there is replaced as put does, but never overwritten in place.
   */
  copy(path: string, from: FileChannel, source: string, { progress, signal }: { progress?: Progress; signal?: AbortSignal } = {}): Promise<void> {
    let total = 0;
    return this.request<undefined>(
      'transfer',
      { type: 'copy', path, link: from.link, source },
      (a, resolve, reject) => {
        if (a.type === 'accept') {
          total = a.size ?? 0;
          progress?.(0, total);
        } else if (a.type === 'progress') {
          progress?.(a.done ?? 0, total);
        } else if (a.type === 'result') {
          if (a.ok) {
            progress?.(total, total);
            resolve(undefined);
          } else reject(errorOf(a));
        }
      },
      { signal },
    );
  }

  private async stream(file: Blob, progress: Progress | undefined, signal: AbortSignal) {
    progress?.(0, file.size);
    for (let at = 0; at < file.size; at += CHUNK) {
      while (this.buffered() > HIGH_WATER && !this.closed && !signal.aborted) {
        await new Promise((r) => setTimeout(r, 20));
      }
      const end = Math.min(at + CHUNK, file.size);
      const chunk = await file.slice(at, end).arrayBuffer();
      if (this.closed || signal.aborted) return;
      this.sendBinary(chunk);
      progress?.(end, file.size);
    }
  }
}

/** The parent of an absolute path; "/" stays "/". */
export function parentOf(path: string): string {
  const p = path.replace(/\/+$/, '');
  const i = p.lastIndexOf('/');
  return i <= 0 ? '/' : p.slice(0, i);
}

export function join(path: string, name: string): string {
  return path.endsWith('/') ? path + name : `${path}/${name}`;
}

/** Whether a name may be created: not empty, no slash, not . or .. */
export function validName(name: string): boolean {
  return name !== '' && name !== '.' && name !== '..' && !name.includes('/') && !name.includes('\0');
}

/** What a file is, for its symbol. */
export type FileKind = 'dir' | 'archive' | 'image' | 'code' | 'config' | 'text';

const KINDS: readonly [FileKind, RegExp][] = [
  ['archive', /\.(gz|tgz|zip|tar|xz|bz2|zst|7z|rar|dump|iso|deb|rpm|jar)$/i],
  ['image', /\.(png|jpe?g|gif|webp|svg|ico|avif|bmp|mp4|webm)$/i],
  ['code', /\.(sh|bash|js|mjs|ts|tsx|jsx|css|html?|sql|py|go|rs|rb|php|pl|java|c|h|cpp|ps1|bat|lua)$/i],
  ['config', /\.(conf|cfg|cnf|ini|env|ya?ml|json|toml|xml|service|properties|pem|crt|key|pub)$|^\.[^.]+$|^(authorized_keys|known_hosts|fstab|hosts|passwd|crontab)$/i],
];

export function kindOfFile(f: Pick<FileEntry, 'name' | 'dir'>): FileKind {
  return f.dir ? 'dir' : (KINDS.find(([, re]) => re.test(f.name))?.[0] ?? 'text');
}

/** A name that is not in taken: « name (2).ext », « name (3).ext »… */
export function freeName(name: string, taken: ReadonlySet<string>): string {
  if (!taken.has(name)) return name;
  const at = /(\.tar)?\.[^.]+$/.exec(name)?.index || name.length;
  for (let n = 2; ; n++) {
    const next = `${name.slice(0, at)} (${String(n)})${name.slice(at)}`;
    if (!taken.has(next)) return next;
  }
}

export type SortKey = 'name' | 'size' | 'mtime';

/** Folders first, then by key; equal ones by name. */
export function sortEntries(entries: readonly FileEntry[], key: SortKey, down: boolean): FileEntry[] {
  const way = down ? -1 : 1;
  const by = (a: FileEntry, b: FileEntry) => (key === 'size' ? a.size - b.size : key === 'mtime' ? a.mtime.localeCompare(b.mtime) : 0);
  return [...entries].sort((a, b) => (a.dir === b.dir ? way * (by(a, b) || a.name.localeCompare(b.name)) : a.dir ? -1 : 1));
}

/** The paths of picked that are not inside another of them. */
export function topmost(picked: ReadonlySet<string>): string[] {
  return [...picked].filter((p) => {
    for (let up = parentOf(p); up !== p && up !== '/'; up = parentOf(up)) if (picked.has(up)) return false;
    return true;
  });
}
