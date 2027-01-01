// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * A ZIP archive without compression, made in the page: a folder downloaded
 * where the browser can only save single files. No ZIP64: 4 GiB and 65,535
 * entries at most.
 */

const TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

/** The CRC-32 of b, continuing from crc. */
export function crc32(b: Uint8Array, crc = 0): number {
  let c = ~crc;
  for (const x of b) c = (TABLE[(c ^ x) & 0xff] ?? 0) ^ (c >>> 8);
  return ~c >>> 0;
}

const LIMIT = 0xffff_ffff;

/** The most a file adds to the archive beside its content and twice its name. */
const OVERHEAD = 30 + 46;

export class Zip {
  private readonly parts: BlobPart[] = [];
  private readonly central: Uint8Array<ArrayBuffer>[] = [];
  private at = 0;
  private centralSize = 0;

  /** Whether size more bytes, under name, still fit. */
  fits(name: string, size: number): boolean {
    const n = new TextEncoder().encode(name).length;
    return this.central.length < 0xffff && this.at + this.centralSize + size + 2 * n + OVERHEAD + 22 <= LIMIT;
  }

  /** Adds a file, or a folder when name ends with "/". */
  add(name: string, content: readonly ArrayBuffer[], mtime: Date) {
    const bytes = new TextEncoder().encode(name);
    let crc = 0;
    let size = 0;
    for (const c of content) {
      crc = crc32(new Uint8Array(c), crc);
      size += c.byteLength;
    }
    const d = Number.isNaN(mtime.getTime()) || mtime.getFullYear() < 1980 ? new Date(1980, 0, 1) : mtime;
    const time = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
    const date = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    // What the local and the central headers share; names are in UTF-8.
    const common = (v: DataView, o: number) => {
      v.setUint16(o, 20, true);
      v.setUint16(o + 2, 0x0800, true);
      v.setUint16(o + 6, time, true);
      v.setUint16(o + 8, date, true);
      v.setUint32(o + 10, crc, true);
      v.setUint32(o + 14, size, true);
      v.setUint32(o + 18, size, true);
      v.setUint16(o + 22, bytes.length, true);
    };
    const local = new Uint8Array(30 + bytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    common(lv, 4);
    local.set(bytes, 30);
    const central = new Uint8Array(46 + bytes.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    common(cv, 6);
    cv.setUint32(42, this.at, true);
    central.set(bytes, 46);
    this.parts.push(local, ...content);
    this.at += local.length + size;
    this.central.push(central);
    this.centralSize += central.length;
  }

  blob(): Blob {
    const end = new Uint8Array(22);
    const v = new DataView(end.buffer);
    v.setUint32(0, 0x06054b50, true);
    v.setUint16(8, this.central.length, true);
    v.setUint16(10, this.central.length, true);
    v.setUint32(12, this.centralSize, true);
    v.setUint32(16, this.at, true);
    return new Blob([...this.parts, ...this.central, end], { type: 'application/zip' });
  }
}
