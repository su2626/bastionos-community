// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

export type RecordingSearchSession = Schemas['RecordingSearchSession'];
export type RecordingSearchHit = Schemas['RecordingSearchHit'];

/** Shortest text the server searches (ADR-0122). */
export const MIN_QUERY = 3;

/** Characters of q as the server counts them (code points). */
export function queryLength(q: string): number {
  return Array.from(q).length;
}

/** mm:ss or h:mm:ss of an offset in milliseconds. */
export function offsetClock(ms: number): string {
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = String(total % 60).padStart(2, '0');
  return h > 0 ? `${String(h)}:${String(m).padStart(2, '0')}:${s}` : `${String(m).padStart(2, '0')}:${s}`;
}

/** What narrows a search in recordings; empty values do not. */
export interface RecordingSearchFilter {
  q: string;
  user: string;
  asset: string;
  protocol: string;
  /** RFC 3339 bounds of the session's start. */
  from?: string | undefined;
  until?: string | undefined;
}

/**
 * One page of the sessions whose recordings or commands hold f.q
 * (ADR-0122). Nothing is asked before the text is long enough: every
 * search is audited.
 */
export function useRecordingSearch(org: string, f: RecordingSearchFilter, cursor: string | undefined, limit: number) {
  return useQuery({
    queryKey: ['recording-search', org, f, cursor, limit],
    queryFn: ({ signal }) =>
      api<Schemas['RecordingSearchPage']>(
        'GET',
        `/orgs/${org}/recording-search${query({ q: f.q, user: f.user, asset: f.asset, protocol: f.protocol, from: f.from, until: f.until, cursor, limit })}`,
        undefined,
        signal,
      ),
    enabled: org !== '' && queryLength(f.q.trim()) >= MIN_QUERY,
    placeholderData: keepPreviousData,
    // A search is audited: not again when the window regains focus.
    refetchOnWindowFocus: false,
    retry: false,
  });
}

/** Splits text around the occurrences of q, ignoring case, for highlighting. */
export function highlight(text: string, q: string): { text: string; hit: boolean }[] {
  const needle = q.toLowerCase();
  if (!needle) return [{ text, hit: false }];
  const hay = text.toLowerCase();
  const out: { text: string; hit: boolean }[] = [];
  let at = 0;
  for (;;) {
    // Lower-casing keeps the length of most texts; when it does not, the
    // text is shown without highlight rather than cut wrongly.
    if (hay.length !== text.length) return [{ text, hit: false }];
    const i = hay.indexOf(needle, at);
    if (i < 0) break;
    if (i > at) out.push({ text: text.slice(at, i), hit: false });
    out.push({ text: text.slice(i, i + needle.length), hit: true });
    at = i + needle.length;
  }
  if (at < text.length) out.push({ text: text.slice(at), hit: false });
  return out;
}
