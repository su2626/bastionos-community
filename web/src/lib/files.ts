// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * Files in the browser (EP-SSH-03): the protocol of the gateway's file
 * browser, over the web terminal's WebSocket, once the ticket (mode sftp)
 * is redeemed and "ready" received. One request at a time; each ends with
 * a result. The gateway checks and reports every operation as for an SFTP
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

/** Why an operation failed: refused by the access policies, missing, or any other failure. */
export type FileErrorCode = 'denied' | 'not_found' | 'failed' | 'closed';

export class FileOpError extends Error {
  constructor(readonly code: FileErrorCode) {
    super(code);
    this.name = 'FileOpError';
  }
}

/** An answer of the gateway to a request. */
interface Answer {
  type: 'result' | 'file' | 'accept';
  id: number;
  ok?: boolean;
  error?: string;
  path?: string;
  size?: number;
  entries?: FileEntry[];
  truncated?: boolean;
}

export function parseAnswer(data: string): Answer | null {
  try {
    const m = JSON.parse(data) as Partial<Answer>;
    if ((m.type === 'result' || m.type === 'file' || m.type === 'accept') && typeof m.id === 'number') return m as Answer;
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
  return new FileOpError(c === 'denied' || c === 'not_found' ? c : 'failed');
}

/** The browser's side of the file protocol, on a socket that is ready. */
export class FileChannel {
  private next = 1;
  private current: Pending | null = null;
  private chain: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(
    private readonly sendText: (s: string) => void,
    private readonly sendBinary: (b: ArrayBuffer) => void,
    private readonly buffered: () => number,
  ) {}

  /** A text message of the gateway; false when it is not an answer. */
  text(data: string): boolean {
    const a = parseAnswer(data);
    if (!a || a.id !== this.current?.id) return a !== null;
    this.current.onAnswer(a);
    return true;
  }

  /** A binary message of the gateway: content of a file being downloaded. */
  binary(b: ArrayBuffer) {
    this.current?.onData?.(b);
  }

  /** The socket ended: what waits fails. */
  close() {
    this.closed = true;
    this.current?.fail(new FileOpError('closed'));
    this.current = null;
  }

  /** Runs op after the operations before it. */
  private run<T>(op: (id: number) => Promise<T>): Promise<T> {
    const p = this.chain.then(() => {
      if (this.closed) throw new FileOpError('closed');
      return op(this.next++);
    });
    this.chain = p.catch(() => undefined);
    return p;
  }

  /** Sends req and waits for answers until done says so. */
  private request<T>(req: Record<string, unknown>, handle: (a: Answer, p: Pending, resolve: (v: T) => void, reject: (e: FileOpError) => void) => void, onData?: (b: ArrayBuffer) => void): Promise<T> {
    return this.run(
      (id) =>
        new Promise<T>((resolve, reject) => {
          const p: Pending = {
            id,
            onAnswer: (a) => {
              handle(a, p, (v) => { this.current = null; resolve(v); }, (e) => { this.current = null; reject(e); });
            },
            fail: reject,
            ...(onData ? { onData } : {}),
          };
          this.current = p;
          this.sendText(JSON.stringify({ ...req, id }));
        }),
    );
  }

  private simple(req: Record<string, unknown>): Promise<void> {
    return this.request<undefined>(req, (a, _p, resolve, reject) => {
      if (a.type !== 'result') return;
      if (a.ok) resolve(undefined);
      else reject(errorOf(a));
    });
  }

  list(path: string): Promise<Listing> {
    return this.request<Listing>({ type: 'list', path }, (a, _p, resolve, reject) => {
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

  /** Downloads path. */
  get(path: string, progress?: Progress): Promise<Blob> {
    const parts: ArrayBuffer[] = [];
    let total = 0;
    let got = 0;
    return this.request<Blob>(
      { type: 'get', path },
      (a, _p, resolve, reject) => {
        if (a.type === 'file') {
          total = a.size ?? 0;
          progress?.(0, total);
          return;
        }
        if (a.type !== 'result') return;
        if (a.ok) resolve(new Blob(parts));
        else reject(errorOf(a));
      },
      (b) => {
        parts.push(b);
        got += b.byteLength;
        progress?.(got, total);
      },
    );
  }

  /** Uploads file to path, replacing what is there. */
  put(path: string, file: Blob, progress?: Progress): Promise<void> {
    return this.request<undefined>({ type: 'put', path, size: file.size }, (a, _p, resolve, reject) => {
      if (a.type === 'accept') {
        void this.stream(file, progress).catch(() => undefined);
        return;
      }
      if (a.type !== 'result') return;
      if (a.ok) resolve(undefined);
      else reject(errorOf(a));
    });
  }

  private async stream(file: Blob, progress?: Progress) {
    progress?.(0, file.size);
    for (let at = 0; at < file.size; at += CHUNK) {
      while (this.buffered() > HIGH_WATER) {
        if (this.closed) return;
        await new Promise((r) => setTimeout(r, 20));
      }
      if (this.closed) return;
      const end = Math.min(at + CHUNK, file.size);
      this.sendBinary(await file.slice(at, end).arrayBuffer());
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

/** path joined with a name. */
export function join(path: string, name: string): string {
  return path.endsWith('/') ? path + name : `${path}/${name}`;
}

/** Whether a name may be created: not empty, no slash, not . or .. */
export function validName(name: string): boolean {
  return name !== '' && name !== '.' && name !== '..' && !name.includes('/') && !name.includes('\0');
}

/** A size for people: bytes, then KiB, MiB, GiB. */
export function humanSize(n: number): string {
  if (n < 1024) return `${String(n)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u] ?? ''}`;
}
