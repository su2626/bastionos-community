// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * The files of the user's computer, beside those of the server (EP-SSH-03).
 *
 * A page cannot read a computer's folders by itself. Where the browser lets
 * the user open one to the page (Chrome and Edge, over HTTPS: the File
 * System Access API), that folder is browsed and downloads are written into
 * it. Everywhere, files dropped or chosen make a list to upload, and
 * downloads go where the browser saves them.
 */

import { FileOpError, join, parentOf, validName, type FileEntry, type Listing } from './files';

// The parts of the File System Access API that TypeScript does not know.
interface PickerWindow {
  showDirectoryPicker?: (o: { id?: string; mode?: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
}
interface Permissions {
  queryPermission?: (o: { mode: 'readwrite' }) => Promise<PermissionState>;
  requestPermission?: (o: { mode: 'readwrite' }) => Promise<PermissionState>;
}
interface DirectoryValues {
  values: () => AsyncIterable<FileSystemHandle>;
}

/** A file being written to the computer. */
export interface LocalWriter {
  write: (b: ArrayBuffer) => void;
  /** Resolves once everything is on disk. */
  close: () => Promise<void>;
  abort: () => Promise<void>;
}

/** What the left side shows. Paths are absolute in it: "/" is its top. */
export interface LocalFiles {
  /** The opened folder, or a list of files to upload. */
  readonly kind: 'folder' | 'tray';
  /** The name of the opened folder; empty for a list. */
  readonly name: string;
  list: (path: string) => Promise<Listing>;
  file: (path: string) => Promise<File>;
}

export function canOpenFolder(): boolean {
  return typeof (window as PickerWindow).showDirectoryPicker === 'function';
}

const day = (ms: number) => new Date(ms).toISOString();
const fileEntry = (f: File): FileEntry => ({ name: f.name, dir: false, size: f.size, mode: '', mtime: day(f.lastModified) });
const dirEntry = (name: string): FileEntry => ({ name, dir: true, size: 0, mode: '', mtime: '' });

/** The segments of an absolute path. */
const parts = (path: string) => path.split('/').filter(Boolean);

/** A failure of the browser's file API, as an operation's. */
function failure(e: unknown): FileOpError {
  if (e instanceof FileOpError) return e;
  const name = e instanceof DOMException ? e.name : '';
  return new FileOpError(name === 'NotFoundError' ? 'not_found' : name === 'NotAllowedError' ? 'local' : 'failed');
}

/** A folder of the computer the user opened to the page. */
export class LocalFolder implements LocalFiles {
  readonly kind = 'folder';

  constructor(private readonly root: FileSystemDirectoryHandle) {}

  get name() {
    return this.root.name;
  }

  private async dir(path: string, create = false): Promise<FileSystemDirectoryHandle> {
    let d = this.root;
    for (const p of parts(path)) d = await d.getDirectoryHandle(p, { create });
    return d;
  }

  async list(path: string): Promise<Listing> {
    try {
      const d = (await this.dir(path)) as FileSystemDirectoryHandle & DirectoryValues;
      const reads: Promise<FileEntry | null>[] = [];
      let truncated = false;
      for await (const h of d.values()) {
        if (reads.length === MAX_ENTRIES) {
          truncated = true;
          break;
        }
        // A file that cannot be read (locked, gone since) is left out.
        reads.push(h.kind === 'directory' ? Promise.resolve(dirEntry(h.name)) : (h as FileSystemFileHandle).getFile().then(fileEntry, () => null));
      }
      return { path, entries: (await Promise.all(reads)).filter((e) => e !== null), truncated };
    } catch (e) {
      throw failure(e);
    }
  }

  async file(path: string): Promise<File> {
    try {
      const names = parts(path);
      const d = await this.dir(parentOf(path));
      return await (await d.getFileHandle(names.at(-1) ?? '')).getFile();
    } catch (e) {
      throw failure(e);
    }
  }

  /** Whether the page may write here, asking the user if need be: call it from a click or a drop. */
  async mayWrite(): Promise<boolean> {
    const h = this.root as FileSystemDirectoryHandle & Permissions;
    if (!h.requestPermission || (await h.queryPermission?.({ mode: 'readwrite' })) === 'granted') return true;
    return (await h.requestPermission({ mode: 'readwrite' }).catch(() => 'denied')) === 'granted';
  }

  async mkdir(path: string): Promise<void> {
    try {
      await this.dir(path, true);
    } catch (e) {
      throw failure(e);
    }
  }

  /** Writes the file path; what was there stays until close. */
  async writer(path: string): Promise<LocalWriter> {
    const name = parts(path).at(-1) ?? '';
    try {
      const d = await this.dir(parentOf(path));
      const existed = await d.getFileHandle(name).then(() => true, () => false);
      const out = await (await d.getFileHandle(name, { create: true })).createWritable();
      let failed: unknown;
      let last: Promise<void> = Promise.resolve();
      return {
        write: (b) => {
          last = last.then(() => (failed === undefined ? out.write(b) : undefined)).catch((e: unknown) => { failed = e; });
        },
        close: async () => {
          await last;
          if (failed !== undefined) throw failure(failed);
          await out.close().catch((e: unknown) => { throw failure(e); });
        },
        abort: async () => {
          await last;
          await out.abort().catch(() => undefined);
          // The empty file created for it goes too.
          if (!existed) await d.removeEntry(name).catch(() => undefined);
        },
      };
    } catch (e) {
      throw failure(e);
    }
  }
}

/** Entries a folder shows at most, as on the server's side. */
const MAX_ENTRIES = 10_000;

/** Files dropped or chosen, to upload: kept as they were given, nothing is read before the upload. */
export class LocalTray implements LocalFiles {
  readonly kind = 'tray';
  readonly name = '';

  private constructor(private readonly dirs: ReadonlyMap<string, ReadonlyMap<string, File | null>>) {}

  static readonly empty = new LocalTray(new Map([['/', new Map()]]));

  get isEmpty() {
    return this.dirs.get('/')?.size === 0;
  }

  list(path: string): Promise<Listing> {
    const d = this.dirs.get(path);
    if (!d) return Promise.reject(new FileOpError('not_found'));
    return Promise.resolve({ path, entries: [...d].map(([name, f]) => (f ? { ...fileEntry(f), name } : dirEntry(name))), truncated: false });
  }

  file(path: string): Promise<File> {
    const f = this.dirs.get(parentOf(path))?.get(path.slice(path.lastIndexOf('/') + 1));
    return f ? Promise.resolve(f) : Promise.reject(new FileOpError('not_found'));
  }

  /** The list with files added; each path is relative to the top (« site/index.html »). */
  add(files: readonly { path: string; file: File | null }[]): LocalTray {
    const dirs = new Map([...this.dirs].map(([p, d]) => [p, new Map(d)] as const));
    for (const { path, file } of files) {
      const names = parts(path);
      if (names.length === 0 || !names.every(validName)) continue;
      let at = '/';
      names.forEach((name, i) => {
        const leaf = i === names.length - 1;
        const here = dirs.get(at) ?? new Map<string, File | null>();
        dirs.set(at, here);
        const next = join(at, name);
        if (leaf && file) {
          here.set(name, file);
          return;
        }
        here.set(name, null);
        if (!dirs.has(next)) dirs.set(next, new Map());
        at = next;
      });
    }
    return new LocalTray(dirs);
  }

  /** The list without paths, and what they hold. */
  without(paths: readonly string[]): LocalTray {
    const gone = (p: string) => paths.some((x) => p === x || p.startsWith(`${x}/`));
    return new LocalTray(
      new Map([...this.dirs].filter(([p]) => !gone(p)).map(([p, d]) => [p, new Map([...d].filter(([name]) => !gone(join(p, name))))] as const)),
    );
  }
}

/** Asks the user for a folder; null when they give none. */
export async function openFolder(write: boolean): Promise<LocalFolder | null> {
  try {
    const h = await (window as PickerWindow).showDirectoryPicker?.({ id: 'bastionos-files', mode: write ? 'readwrite' : 'read' });
    return h ? new LocalFolder(h) : null;
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return null;
    throw failure(e);
  }
}

/** The files of an input, folders included (webkitdirectory). */
export function chosen(files: FileList | null): { path: string; file: File }[] {
  return Array.from(files ?? []).map((file) => ({ path: file.webkitRelativePath || file.name, file }));
}

/** The files of a drop, with what dropped folders hold. Call it in the drop event: its items do not outlive it. */
export async function dropped(data: DataTransfer): Promise<{ path: string; file: File | null }[]> {
  const items = Array.from(data.items).filter((i) => i.kind === 'file');
  const roots = items.map((i) => i.webkitGetAsEntry());
  if (!roots.some((r) => r?.isDirectory)) return Array.from(data.files).map((file) => ({ path: file.name, file }));
  const out: { path: string; file: File | null }[] = [];
  const walk = async (e: FileSystemEntry, at: string): Promise<void> => {
    const path = `${at}${e.name}`;
    if (e.isFile) {
      const file = await new Promise<File | null>((resolve) => { (e as FileSystemFileEntry).file(resolve, () => { resolve(null); }); });
      if (file) out.push({ path, file });
      return;
    }
    out.push({ path, file: null });
    const reader = (e as FileSystemDirectoryEntry).createReader();
    // A reader gives its entries by batches, until an empty one.
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((resolve) => { reader.readEntries(resolve, () => { resolve([]); }); });
      if (batch.length === 0) return;
      for (const x of batch) await walk(x, `${path}/`);
    }
  };
  for (const r of roots) if (r) await walk(r, '');
  return out;
}
