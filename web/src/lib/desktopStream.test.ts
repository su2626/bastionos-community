// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import GuacamoleLib from '../vendor/guacamole/guacamole-common';
import { desktopStream, type Cast, type CastEvent } from './recordings';

interface Recording {
  onload: (() => void) | null;
  onerror: ((message: string) => void) | null;
  getDuration(): number;
}
const { SessionRecording } = GuacamoleLib as unknown as { SessionRecording: new (source: Blob) => Recording };

const instruction = (...args: string[]) => args.map((a) => `${String(Array.from(a).length)}.${a}`).join(',') + ';';

function cast(...data: string[]): Cast {
  const events: CastEvent[] = data.map((d, i) => ({ t: i, kind: 'o', data: d }));
  return { kind: 'guacamole', width: 100, height: 80, command: 'vnc', events, duration: events.length };
}

describe('desktopStream', () => {
  // jsdom has no canvas.
  beforeEach(() => {
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ save: () => undefined, restore: () => undefined } as never);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('keeps the lengths of names with characters of several bytes', () => {
    const c = cast(instruction('name', 'Écran 😀'), instruction('sync', '1000'));
    c.events.push({ t: 2, kind: 'r', data: '10x10' });
    expect(desktopStream(c)).toBe('4.name,7.?cran ?;4.sync,4.1000;');
  });

  it('is read whole by the player, whatever the block a character falls in', async () => {
    // Blocks of 256 KiB: some characters are cut by their ends.
    const data = [instruction('sync', '1000')];
    for (let i = 1; i <= 120; i++) data.push(instruction('name', 'é😀'.repeat(1000)), instruction('sync', String(1000 + i)));
    const duration = await new Promise<number>((resolve, reject) => {
      const rec = new SessionRecording(new Blob([desktopStream(cast(...data))]));
      rec.onerror = (m) => { reject(new Error(m)); };
      rec.onload = () => { resolve(rec.getDuration()); };
    });
    expect(duration).toBe(120);
  });
});
