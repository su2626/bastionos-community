// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { DemoFiles } from '../demo/files';
import { folderHandle, type Tree } from '../test/localfs';
import { downloadAsBlob, downloadTo, removeAll, upload, type JobProgress } from './fileJobs';
import { FileChannel, FileOpError } from './files';
import { LocalFolder, LocalTray } from './localFiles';
import { duration, TransferQueue } from './transferQueue';
import { crc32, Zip } from './zip';

const dir = (name: string) => ({ name, dir: true, size: 0, mode: '', mtime: '' });

function server() {
  const remote = new DemoFiles('/home/ops', (m) => { ch.text(JSON.stringify(m)); }, (b) => { ch.binary(b); }, { delay: 0 });
  const ch: FileChannel = new FileChannel(
    (s) => { remote.request(JSON.parse(s) as Record<string, unknown>); },
    (b) => { remote.binary(new Uint8Array(b)); },
    () => 0,
    remote.link,
  );
  const abort = new AbortController();
  const seen: JobProgress[] = [];
  return { ch, abort, seen, job: { channel: ch, signal: abort.signal, progress: (p: JobProgress) => { seen.push(p); } } };
}

const site = () => LocalTray.empty.add([
  { path: 'site/index.html', file: new File(['<html>'], 'index.html') },
  { path: 'site/css/app.css', file: new File(['body{}'], 'app.css') },
  { path: 'site/empty', file: null },
]);

describe('file jobs', () => {
  it('uploads a folder, then brings it back into a folder of the computer', async () => {
    const { ch, job, seen } = server();
    await expect(upload(job, site(), '/site', dir('site'), '/home/ops/site')).resolves.toEqual([]);
    expect(seen.at(-1)).toEqual({ files: 2, done: 12, total: 12, inPlace: false });
    expect((await ch.list('/home/ops/site')).entries.map((e) => e.name).sort()).toEqual(['css', 'empty', 'index.html']);

    const disk: Tree = {};
    const folder = new LocalFolder(folderHandle('work', disk));
    await expect(downloadTo(job, folder, '/home/ops/site', dir('site'), '/copy')).resolves.toEqual([]);
    expect(disk).toEqual({ copy: { css: { 'app.css': 'body{}' }, empty: {}, 'index.html': '<html>' } });

    // Over a folder that is already there: merged.
    await expect(upload(job, site(), '/site', dir('site'), '/home/ops/site')).resolves.toEqual([]);
  });

  it('copies a folder from one asset to another, nothing of it through the browser', async () => {
    const from = server();
    const { ch, job, seen } = server();
    await upload(from.job, site(), '/site', dir('site'), '/home/ops/site');
    const get = vi.spyOn(from.ch, 'get');
    const put = vi.spyOn(ch, 'put');
    await expect(upload(job, from.ch, '/home/ops/site', dir('site'), '/home/ops/copy')).resolves.toEqual([]);
    expect(seen.at(-1)).toEqual({ files: 2, done: 12, total: 12, inPlace: false });
    expect((await ch.list('/home/ops/copy')).entries.map((e) => e.name).sort()).toEqual(['css', 'empty', 'index.html']);
    expect(get).not.toHaveBeenCalled();
    expect(put).not.toHaveBeenCalled();
    const back = await downloadAsBlob(job, '/home/ops/copy/css/app.css', { ...dir('app.css'), dir: false });
    expect(await back.blob.text()).toBe('body{}');
    // A session the gateway does not know.
    const lost = new FileChannel(() => undefined, () => undefined, () => 0, 'gone');
    await expect(upload(job, lost, '/srv/x', { ...dir('..'), dir: false }, '/home/ops/x')).rejects.toEqual(new FileOpError('failed'));
    await expect(ch.copy('/home/ops/x', lost, '/home/ops/README.md')).rejects.toEqual(new FileOpError('no_link'));
  });

  it('gives back what failed in a folder, and goes on', async () => {
    const { ch, job } = server();
    const disk: Tree = {};
    // .ssh cannot be read on the server.
    const failed = await downloadTo(job, new LocalFolder(folderHandle('work', disk)), '/home/ops', dir('ops'), '/ops').catch((e: unknown) => e);
    expect(failed).toEqual(['.ssh']);
    expect(Object.keys(disk.ops as Tree)).toContain('README.md');
    // A folder the server refuses is not transferred at all.
    await expect(upload(job, site(), '/site', dir('site'), '/etc/site')).rejects.toEqual(new FileOpError('denied'));
    await expect(ch.list('/etc/site')).rejects.toEqual(new FileOpError('not_found'));
  }, 20_000);

  it('makes a ZIP archive of a folder where none can be opened', async () => {
    const { job } = server();
    await upload(job, site(), '/site', dir('site'), '/home/ops/site');
    const { blob, name, failed } = await downloadAsBlob(job, '/home/ops/site', dir('site'));
    expect([name, failed]).toEqual(['site.zip', []]);
    const text = new TextDecoder('latin1').decode(await readBlob(blob));
    expect(text.startsWith('PK\x03\x04')).toBe(true);
    for (const x of ['site/', 'site/empty/', 'site/index.html<html>', 'site/css/app.cssbody{}']) expect(text).toContain(x);
  });

  it('refuses a folder whose own name leads elsewhere', async () => {
    const { job } = server();
    for (const name of ['..', '..\\..\\x', 'a/b']) {
      await expect(downloadAsBlob(job, '/home/ops/releases', dir(name))).rejects.toEqual(new FileOpError('failed'));
      await expect(downloadTo(job, new LocalFolder(folderHandle('work', {})), '/home/ops/releases', dir(name), '/x')).rejects.toEqual(new FileOpError('failed'));
    }
  });

  it('stops where it is, and leaves no half file on the computer', async () => {
    const { abort, job } = server();
    const disk: Tree = {};
    const entry = { name: 'app-2026-12-28.tar.gz', dir: false, size: 50_000_000, mode: '', mtime: '' };
    const going = downloadTo(job, new LocalFolder(folderHandle('work', disk)), `/home/ops/backups/${entry.name}`, entry, `/${entry.name}`);
    setTimeout(() => { abort.abort(); }, 20);
    await expect(going).rejects.toEqual(new FileOpError('canceled'));
    expect(disk).toEqual({});
  });

  it('deletes a folder with what it holds', async () => {
    const { ch } = server();
    await removeAll(ch, '/home/ops/releases', true);
    expect((await ch.list('/home/ops')).entries.map((e) => e.name)).not.toContain('releases');
  });
});

/** jsdom has no Blob.arrayBuffer. */
function readBlob(b: Blob): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => { resolve(r.result as ArrayBuffer); };
    r.onerror = () => { reject(new Error('unreadable')); };
    r.readAsArrayBuffer(b);
  });
}

describe('the list of files to upload', () => {
  it('keeps the folders, leaves out unsafe names, and lets go of what is taken out', async () => {
    const tray = site().add([{ path: '../evil', file: new File(['x'], 'evil') }, { path: 'a.txt', file: new File(['a'], 'a.txt') }]);
    expect((await tray.list('/')).entries.map((e) => [e.name, e.dir])).toEqual([['site', true], ['a.txt', false]]);
    const less = tray.without(['/site']);
    expect((await less.list('/')).entries.map((e) => e.name)).toEqual(['a.txt']);
    await expect(less.file('/site/index.html')).rejects.toEqual(new FileOpError('not_found'));
    expect(less.without(['/a.txt']).isEmpty).toBe(true);
  });
});

describe('zip', () => {
  it('has the CRC of the format, and refuses what would need ZIP64', () => {
    expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926);
    const z = new Zip();
    expect(z.fits('a', 1000)).toBe(true);
    expect(z.fits('a', 0xffff_ffff)).toBe(false);
  });
});

describe('transfer queue', () => {
  const add = (q: TransferQueue, name: string, work: (s: AbortSignal) => Promise<string[]>) => { q.add({ way: 'up', name, dir: false, to: '/', size: 1, work }); };
  const states = (q: TransferQueue) => q.snapshot().map((x) => `${x.name} ${x.state} ${x.error ?? ''}`.trim());
  const tick = () => new Promise((r) => setTimeout(r, 0));

  it('runs one at a time, stops, starts again and clears', async () => {
    const q = new TransferQueue();
    let end: (failed: string[]) => void = () => undefined;
    let tries = 0;
    add(q, 'a', () => new Promise((r) => { end = r; }));
    add(q, 'b', () => (tries++ === 0 ? Promise.reject(new FileOpError('denied')) : Promise.resolve([])));
    add(q, 'c', () => Promise.resolve(['x']));
    expect(states(q)).toEqual(['c waiting', 'b waiting', 'a running']);
    q.stop(3);
    end([]);
    await tick();
    expect(states(q)).toEqual(['c error canceled', 'b error denied', 'a done']);
    q.again(2);
    await tick();
    expect(states(q)).toEqual(['b done', 'c error canceled', 'a done']);
    q.again(3);
    await tick();
    expect(q.snapshot()[0]).toMatchObject({ name: 'c', state: 'error', failed: ['x'] });
    q.clear();
    expect(states(q)).toEqual([]);
  });

  it('stops everything when the browser goes away', async () => {
    const q = new TransferQueue();
    add(q, 'a', (s) => new Promise((_r, no) => { s.addEventListener('abort', () => { no(new FileOpError('canceled')); }); }));
    add(q, 'b', () => Promise.resolve([]));
    q.dispose();
    await tick();
    expect(states(q)).toEqual(['b error closed', 'a error canceled']);
  });

  it('says at once that a file is overwritten in place', async () => {
    const q = new TransferQueue();
    let end: (failed: string[]) => void = () => undefined;
    q.add({ way: 'up', name: 'a', dir: false, to: '/', size: 9, work: (_s, progress) => {
      progress({ files: 1, done: 0, total: 9, inPlace: false });
      progress({ files: 1, done: 0, total: 9, inPlace: true });
      return new Promise((r) => { end = r; });
    } });
    expect(q.snapshot()[0]).toMatchObject({ state: 'running', inPlace: true });
    end([]);
    await tick();
    expect(states(q)).toEqual(['a done']);
  });

  it('writes durations', () => {
    expect([0.2, 59, 61, 3700].map(duration)).toEqual(['1 s', '59 s', '1 min 01 s', '1 h 01']);
  });
});
