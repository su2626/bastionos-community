// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { CHUNK, FileChannel, FileOpError, join, parentOf, parseAnswer, validName } from './files';

function channel() {
  const texts: Record<string, unknown>[] = [];
  const binaries: ArrayBuffer[] = [];
  let buffered = 0;
  const ch = new FileChannel(
    (s) => texts.push(JSON.parse(s) as Record<string, unknown>),
    (b) => binaries.push(b),
    () => buffered,
  );
  return {
    ch,
    texts,
    binaries,
    setBuffered: (n: number) => {
      buffered = n;
    },
    answer: (m: object) => ch.text(JSON.stringify(m)),
  };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

describe('file channel', () => {
  it('sends one request at a time, each answered by its id', async () => {
    const { ch, texts, answer } = channel();
    const list = ch.list('/home');
    const mkdir = ch.mkdir('/home/d');
    await tick();
    expect(texts).toEqual([{ type: 'list', id: 1, path: '/home' }]);
    // A stray answer changes nothing.
    expect(answer({ type: 'result', id: 9, ok: true })).toBe(true);
    expect(ch.text('{"type":"ready"}')).toBe(false);
    answer({ type: 'result', id: 1, ok: true, path: '/home', entries: [{ name: 'a', dir: false, size: 1, mode: '-rw-------', mtime: '' }] });
    await expect(list).resolves.toEqual({ path: '/home', entries: [{ name: 'a', dir: false, size: 1, mode: '-rw-------', mtime: '' }], truncated: false });
    await tick();
    expect(texts[1]).toEqual({ type: 'mkdir', id: 2, path: '/home/d' });
    answer({ type: 'result', id: 2, ok: false, error: 'denied' });
    await expect(mkdir).rejects.toEqual(new FileOpError('denied'));
    const rm = ch.remove('/home/d', true);
    await tick();
    expect(texts[2]).toEqual({ type: 'rmdir', id: 3, path: '/home/d' });
    answer({ type: 'result', id: 3, ok: false, error: 'weird' });
    await expect(rm).rejects.toEqual(new FileOpError('failed'));
  });

  it('downloads the binary messages between the size and the result', async () => {
    const { ch, texts, answer } = channel();
    const seen: [number, number][] = [];
    const parts: ArrayBuffer[] = [];
    const got = ch.get('/f', (b) => { parts.push(b); }, { progress: (d, t) => { seen.push([d, t]); } });
    await tick();
    expect(texts).toEqual([{ type: 'get', id: 1, path: '/f' }]);
    answer({ type: 'file', id: 1, size: 6 });
    ch.binary(new TextEncoder().encode('abc').buffer);
    ch.binary(new TextEncoder().encode('def').buffer);
    answer({ type: 'result', id: 1, ok: true });
    await got;
    expect(await new Blob(parts).text()).toBe('abcdef');
    expect(seen).toEqual([[0, 6], [3, 6], [6, 6]]);
  });

  it('reads folders during a transfer, one transfer at a time', async () => {
    const { ch, texts, answer } = channel();
    const parts: ArrayBuffer[] = [];
    const got = ch.get('/big', (b) => { parts.push(b); });
    const next = ch.get('/next', () => undefined);
    await tick();
    const list = ch.list('/');
    await tick();
    expect(texts.map((m) => [m.type, m.id])).toEqual([['get', 1], ['list', 2]]);
    answer({ type: 'file', id: 1, size: 1 });
    answer({ type: 'result', id: 2, ok: true, path: '/', entries: [] });
    await expect(list).resolves.toMatchObject({ path: '/' });
    ch.binary(new TextEncoder().encode('x').buffer);
    answer({ type: 'result', id: 1, ok: true });
    await got;
    expect(parts).toHaveLength(1);
    await tick();
    expect(texts[2]).toMatchObject({ type: 'get', id: 3, path: '/next' });
    ch.close();
    await expect(next).rejects.toEqual(new FileOpError('closed'));
  });

  it('stops a transfer: the gateway is told, nothing more is sent, the answer ends it', async () => {
    const { ch, texts, binaries, answer, setBuffered } = channel();
    const stop = new AbortController();
    const up = ch.put('/up', new Blob([new Uint8Array(3 * CHUNK)]), { signal: stop.signal });
    await tick();
    setBuffered(64 * 1024 * 1024);
    answer({ type: 'accept', id: 1 });
    await tick();
    stop.abort();
    expect(texts.at(-1)).toEqual({ type: 'cancel', id: 1 });
    setBuffered(0);
    await new Promise((r) => setTimeout(r, 60));
    expect(binaries).toHaveLength(0);
    answer({ type: 'result', id: 1, ok: false, error: 'canceled' });
    await expect(up).rejects.toEqual(new FileOpError('canceled'));
    // One stopped before its turn is never asked for.
    await expect(ch.put('/later', new Blob(['a']), { signal: stop.signal })).rejects.toEqual(new FileOpError('canceled'));
    expect(texts).toHaveLength(2);
  });

  it('uploads in chunks once accepted, waiting while the socket is full', async () => {
    const { ch, texts, binaries, answer, setBuffered } = channel();
    const file = new Blob([new Uint8Array(CHUNK + 10)]);
    const done = ch.put('/up', file);
    await tick();
    expect(texts).toEqual([{ type: 'put', id: 1, path: '/up', size: CHUNK + 10 }]);
    expect(binaries).toHaveLength(0);
    setBuffered(64 * 1024 * 1024);
    answer({ type: 'accept', id: 1 });
    await new Promise((r) => setTimeout(r, 50));
    expect(binaries).toHaveLength(0);
    setBuffered(0);
    await vi.waitFor(() => {
      expect(binaries.map((b) => b.byteLength)).toEqual([CHUNK, 10]);
    });
    answer({ type: 'result', id: 1, ok: true });
    await expect(done).resolves.toBeUndefined();
  });

  it('a refused upload sends nothing; a closed channel fails what waits and what follows', async () => {
    const { ch, binaries, answer } = channel();
    const refused = ch.put('/x', new Blob(['abc']));
    await tick();
    answer({ type: 'result', id: 1, ok: false, error: 'denied' });
    await expect(refused).rejects.toEqual(new FileOpError('denied'));
    expect(binaries).toHaveLength(0);
    const waiting = ch.list('/');
    await tick();
    ch.close();
    await expect(waiting).rejects.toEqual(new FileOpError('closed'));
    await expect(ch.list('/')).rejects.toEqual(new FileOpError('closed'));
  });
});

describe('paths', () => {
  it('goes up, joins and checks names', () => {
    expect(parentOf('/home/u/')).toBe('/home');
    expect(parentOf('/home')).toBe('/');
    expect(parentOf('/')).toBe('/');
    expect(join('/', 'a')).toBe('/a');
    expect(join('/home', 'a')).toBe('/home/a');
    expect(['a', 'a b', '.env'].every(validName)).toBe(true);
    expect(['', '.', '..', 'a/b', 'a\0'].some(validName)).toBe(false);
    expect(parseAnswer('{"type":"result"}')).toBeNull();
    expect(parseAnswer('nope')).toBeNull();
  });
});
