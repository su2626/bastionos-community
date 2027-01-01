// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { api, ApiError, type Schemas } from './http';

export type Recording = Schemas['Recording'];

/** The recordings of a connection, by channel (EP-SSH-04). */
export function useRecordings(org: string, connection: string) {
  return useQuery({
    queryKey: ['recordings', org, connection],
    queryFn: ({ signal }) =>
      api<Schemas['RecordingList']>('GET', `/orgs/${org}/connections/${connection}/recordings`, undefined, signal),
    enabled: org !== '' && connection !== '',
  });
}

/** One event of a recording: output ("o") or a terminal size change ("r"), at t seconds. */
export interface CastEvent {
  t: number;
  kind: 'o' | 'r';
  data: string;
}

/** A parsed asciicast v2 recording. */
export interface Cast {
  /**
   * What the output holds: a terminal's, or the Guacamole instructions
   * of a remote desktop (ADR-0067), whose width and height are pixels.
   */
  kind: 'terminal' | 'guacamole';
  width: number;
  height: number;
  command: string;
  events: CastEvent[];
  /** Seconds from the start to the last event. */
  duration: number;
}

/** Raised when the stream is not an asciicast v2 recording. */
export class CastError extends Error {
  constructor() {
    super('Not an asciicast v2 recording');
    this.name = 'CastError';
  }
}

/**
 * Largest terminal replayed, in cells. The gateway accepts sizes asked by
 * the SSH client up to 10,000 columns or rows; the player draws every cell
 * on each frame, so a huge size would freeze the auditor's browser.
 */
export const MAX_CELLS = 200_000;

/** Raised when the recording asks for a terminal larger than MAX_CELLS. */
export class CastTooLargeError extends Error {
  constructor() {
    super('Recording terminal too large to replay');
    this.name = 'CastTooLargeError';
  }
}

function checkSize(cols: number, rows: number): void {
  if (cols * rows > MAX_CELLS) throw new CastTooLargeError();
}

/**
 * Parses an asciicast v2 stream. Unknown event types are skipped; times
 * never go backwards. A line that is not JSON makes the whole recording
 * invalid: a replay must not show part of a damaged recording as if it
 * were whole.
 */
export function parseCast(text: string): Cast {
  const lines = text.split('\n').filter((l) => l.trim() !== '');
  const first = lines.shift();
  if (first === undefined) throw new CastError();
  let header: unknown;
  try {
    header = JSON.parse(first);
  } catch {
    throw new CastError();
  }
  const h = header as { version?: unknown; width?: unknown; height?: unknown; command?: unknown; bastion_kind?: unknown };
  if (
    h.version !== 2 ||
    typeof h.width !== 'number' ||
    typeof h.height !== 'number' ||
    !Number.isInteger(h.width) ||
    !Number.isInteger(h.height) ||
    h.width < 1 ||
    h.height < 1
  )
    throw new CastError();
  const kind = h.bastion_kind === 'guacamole' ? 'guacamole' : 'terminal';
  if (h.bastion_kind !== undefined && kind !== 'guacamole') throw new CastError();
  if (kind === 'terminal') checkSize(h.width, h.height);
  const events: CastEvent[] = [];
  let last = 0;
  for (const line of lines) {
    let ev: unknown;
    try {
      ev = JSON.parse(line);
    } catch {
      throw new CastError();
    }
    if (!Array.isArray(ev) || ev.length < 3) throw new CastError();
    const [at, type, data] = ev as unknown[];
    if (typeof at !== 'number' || typeof data !== 'string') throw new CastError();
    if (type !== 'o' && type !== 'r') continue;
    if (type === 'r' && kind === 'terminal') {
      const size = parseSize(data);
      if (size) checkSize(size.cols, size.rows);
    }
    last = Math.max(last, at);
    events.push({ t: last, kind: type, data });
  }
  return {
    kind,
    width: h.width,
    height: h.height,
    command: typeof h.command === 'string' ? h.command : '',
    events,
    duration: last,
  };
}

/**
 * The Guacamole instructions of a remote desktop's recording, for the
 * player. It counts characters but cuts the stream in bytes, so a single
 * accent, as in the name of a VNC desktop, made it lose its place. Only
 * names hold such characters (images are base64) and none is shown:
 * each is replaced by one of a single byte.
 */
export function desktopStream(cast: Cast): string {
  return cast.events
    .filter((e) => e.kind === 'o')
    .map((e) => e.data)
    .join('')
    .replace(/[^\p{ASCII}]/gu, '?');
}

/**
 * Shortens pauses longer than limit seconds to limit, as players commonly
 * do, so that a session left idle for an hour replays in a moment. The
 * original times are not shown anywhere else in the player.
 */
export function capIdle(cast: Cast, limit: number): Cast {
  let shift = 0;
  let prev = 0;
  const events = cast.events.map((e) => {
    const gap = e.t - prev;
    if (gap > limit) shift += gap - limit;
    prev = e.t;
    return { ...e, t: e.t - shift };
  });
  return { ...cast, events, duration: Math.max(0, cast.duration - shift) };
}

/**
 * The position, in the times of capped (made by capIdle from original),
 * at which the event that the original recording shows at `at` seconds
 * has been written: where a replay opened "at" a moment starts.
 */
export function cappedPosition(original: Cast, capped: Cast, at: number): number {
  if (at <= 0) return 0;
  const i = eventsUntil(original, at + 0.0005) - 1;
  if (i < 0) return 0;
  return Math.min(capped.duration, capped.events[i]?.t ?? capped.duration);
}

/** Parses a "120x40" size event. */
export function parseSize(data: string): { cols: number; rows: number } | null {
  const m = /^(\d+)x(\d+)$/.exec(data);
  if (!m) return null;
  const cols = Number(m[1]);
  const rows = Number(m[2]);
  return cols > 0 && rows > 0 ? { cols, rows } : null;
}

/** Index of the first event after t: the events before it are on screen at t. */
export function eventsUntil(cast: Cast, t: number): number {
  let lo = 0;
  let hi = cast.events.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if ((cast.events[mid]?.t ?? 0) <= t) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Downloads and parses the recording of a channel. Every call is audited
 * by the control plane. A stream cut by the server (the object turned out
 * to be damaged) rejects instead of returning part of it.
 */
export async function fetchCast(org: string, connection: string, channel: number, signal?: AbortSignal): Promise<Cast> {
  const res = await fetch(`/api/v1/orgs/${org}/connections/${connection}/recordings/${String(channel)}`, {
    headers: { Accept: 'application/x-asciicast, application/problem+json' },
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
  });
  if (!res.ok) {
    let code = 'HTTP_' + String(res.status);
    let title = `HTTP ${String(res.status)}`;
    try {
      const p = (await res.json()) as { code?: unknown; title?: unknown };
      if (typeof p.code === 'string') code = p.code;
      if (typeof p.title === 'string') title = p.title;
    } catch {
      // not a problem document
    }
    throw new ApiError(res.status, code, title);
  }
  return parseCast(await res.text());
}

/** Fetches a recording once per channel; replays are audited, so it is not refetched in the background. */
export function useCast(org: string, connection: string, channel: number | null) {
  return useQuery({
    queryKey: ['cast', org, connection, channel],
    queryFn: ({ signal }) => fetchCast(org, connection, channel ?? 0, signal),
    enabled: channel !== null,
    staleTime: Infinity,
    gcTime: 5 * 60_000,
    retry: false,
    refetchOnWindowFocus: false,
  });
}
