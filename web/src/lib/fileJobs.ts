// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * What a transfer of the file browser does, file or folder: read what there
 * is to send, then send it file after file. A file that fails does not stop
 * a folder: its path is given back with the others that failed.
 */

import { FileChannel, FileOpError, join, validName, type FileEntry, type Listing } from './files';
import type { LocalFiles, LocalFolder } from './localFiles';
import { Zip } from './zip';

export interface JobProgress {
  files: number;
  done: number;
  total: number;
  /** The file going overwrites another in place: stopping now leaves that one incomplete. */
  inPlace: boolean;
}

export interface Job {
  channel: FileChannel;
  signal: AbortSignal;
  progress: (p: JobProgress) => void;
}

interface Found {
  /** Relative to what is transferred: "" for itself. */
  rel: string;
  entry: FileEntry;
}

/** Whether e ends the whole transfer, not one of its files. */
const fatal = (e: unknown) => e instanceof FileOpError && (e.code === 'canceled' || e.code === 'closed');

function check(signal: AbortSignal) {
  if (signal.aborted) throw new FileOpError('canceled');
}

/** False for a name the other side could take for another place. */
const safeName = (name: string) => validName(name) && !name.includes('\\');

/** Everything under the folder path, folders before what they hold; failed gets what could not be read. */
async function walk(list: (p: string) => Promise<Listing>, path: string, signal: AbortSignal, failed: string[]): Promise<Found[]> {
  const out: Found[] = [];
  const queue = [''];
  for (let rel = queue.shift(); rel !== undefined; rel = queue.shift()) {
    check(signal);
    const at = rel === '' ? path : join(path, rel);
    let l: Listing;
    try {
      l = await list(at);
    } catch (e) {
      // The folder itself: there is nothing to transfer.
      if (rel === '' || fatal(e)) throw e;
      failed.push(rel);
      continue;
    }
    // Past the limit of a listing, the rest is not seen: say so.
    if (l.truncated) failed.push(rel === '' ? '…' : `${rel}/…`);
    for (const entry of l.entries) {
      const r = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (!safeName(entry.name)) {
        failed.push(r);
        continue;
      }
      out.push({ rel: r, entry });
      if (entry.dir) queue.push(r);
    }
  }
  return out;
}

/** Runs one after the other; adds up their progress. */
async function each(job: Job, files: readonly Found[], failed: string[], one: (f: Found, progress: (done: number) => void, onInPlace: () => void) => Promise<void>) {
  let total = files.reduce((n, f) => n + f.entry.size, 0);
  let before = 0;
  let inPlace = false;
  const say = (done: number) => { job.progress({ files: files.length, done: before + done, total, inPlace }); };
  say(0);
  for (const f of files) {
    check(job.signal);
    let size = f.entry.size;
    try {
      await one(f, (done) => {
        // A file that grew since it was listed.
        if (done > size) {
          total += done - size;
          size = done;
        }
        say(done);
      }, () => {
        inPlace = true;
        say(0);
      });
    } catch (e) {
      if (fatal(e) || f.rel === '') throw e;
      failed.push(f.rel);
    }
    before += size;
    inPlace = false;
    say(0);
  }
}

/** Puts the file or folder from, of this computer or of another asset, at the path to; returns what failed inside a folder. */
export async function upload(job: Job, source: LocalFiles | FileChannel, from: string, entry: FileEntry, to: string): Promise<string[]> {
  const failed: string[] = [];
  const { channel, signal } = job;
  // The other asset names it.
  if (source instanceof FileChannel && !safeName(entry.name)) throw new FileOpError('failed');
  const put = async (path: string, dest: string, progress: (done: number) => void, onInPlace: () => void) => {
    if (source instanceof FileChannel) await channel.copy(dest, source, path, { progress, signal });
    else await channel.put(dest, await source.file(path), { progress, signal, onInPlace });
  };
  if (!entry.dir) {
    await each(job, [{ rel: '', entry }], failed, (_f, progress, onInPlace) => put(from, to, progress, onInPlace));
    return failed;
  }
  const found = await walk((p) => source.list(p), from, signal, failed);
  const mkdir = async (p: string) => {
    try {
      await channel.mkdir(p);
    } catch (e) {
      // It may exist: then it can be read.
      if (fatal(e)) throw e;
      await channel.list(p).catch(() => { throw e; });
    }
  };
  await mkdir(to);
  for (const d of found) {
    if (!d.entry.dir) continue;
    check(signal);
    await mkdir(join(to, d.rel)).catch((e: unknown) => {
      if (fatal(e)) throw e;
      failed.push(d.rel);
    });
  }
  await each(job, found.filter((f) => !f.entry.dir), failed, (f, progress, onInPlace) => put(join(from, f.rel), join(to, f.rel), progress, onInPlace));
  return failed;
}

/** Downloads the file or folder from into the folder opened on the computer. */
export async function downloadTo(job: Job, local: LocalFolder, from: string, entry: FileEntry, to: string): Promise<string[]> {
  const failed: string[] = [];
  const { channel, signal } = job;
  if (!safeName(entry.name)) throw new FileOpError('failed');
  const one = async (path: string, dest: string, progress: (done: number) => void) => {
    const w = await local.writer(dest);
    try {
      await channel.get(path, w.write, { progress, signal });
    } catch (e) {
      await w.abort();
      throw e;
    }
    await w.close();
  };
  if (!entry.dir) {
    await each(job, [{ rel: '', entry }], failed, (_f, progress) => one(from, to, progress));
    return failed;
  }
  const found = await walk((p) => channel.list(p), from, signal, failed);
  await local.mkdir(to);
  for (const d of found) {
    if (d.entry.dir) await local.mkdir(join(to, d.rel)).catch(() => { failed.push(d.rel); });
  }
  await each(job, found.filter((f) => !f.entry.dir), failed, (f, progress) => one(join(from, f.rel), join(to, f.rel), progress));
  return failed;
}

/** Downloads the file or folder from for the browser to save: a folder as a ZIP archive. It is held in memory until then. */
export async function downloadAsBlob(job: Job, from: string, entry: FileEntry): Promise<{ blob: Blob; name: string; failed: string[] }> {
  const failed: string[] = [];
  const { channel, signal } = job;
  const read = async (path: string, progress: (done: number) => void) => {
    const parts: ArrayBuffer[] = [];
    await channel.get(path, (b) => { parts.push(b); }, { progress, signal });
    return parts;
  };
  if (!entry.dir) {
    let parts: ArrayBuffer[] = [];
    await each(job, [{ rel: '', entry }], failed, async (_f, progress) => { parts = await read(from, progress); });
    return { blob: new Blob(parts), name: entry.name, failed };
  }
  // The names inside are checked by walk; this one leads them all.
  if (!safeName(entry.name)) throw new FileOpError('failed');
  const zip = new Zip();
  const found = await walk((p) => channel.list(p), from, signal, failed);
  zip.add(`${entry.name}/`, [], new Date(entry.mtime));
  for (const d of found) if (d.entry.dir) zip.add(`${entry.name}/${d.rel}/`, [], new Date(d.entry.mtime));
  await each(job, found.filter((f) => !f.entry.dir), failed, async (f, progress) => {
    const name = `${entry.name}/${f.rel}`;
    if (!zip.fits(name, f.entry.size)) throw new FileOpError('failed');
    const parts = await read(join(from, f.rel), progress);
    if (!zip.fits(name, parts.reduce((n, p) => n + p.byteLength, 0))) throw new FileOpError('failed');
    zip.add(name, parts, new Date(f.entry.mtime));
  });
  return { blob: zip.blob(), name: `${entry.name}.zip`, failed };
}

/** Deletes the file or folder path, with everything a folder holds. A link is deleted, never followed. */
export async function removeAll(channel: FileChannel, path: string, dir: boolean): Promise<void> {
  if (dir) {
    const l = await channel.list(path);
    for (const e of l.entries) await removeAll(channel, join(path, e.name), e.dir);
  }
  await channel.remove(path, dir);
}
