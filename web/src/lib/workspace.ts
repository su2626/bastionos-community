// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import type { Mode } from './targets';
import { readSaved, type SavedSplit } from './split';

/**
 * Per-user conveniences of the terminal space, kept in the browser only:
 * recent connections, favourite assets and the "connect automatically"
 * choices. Losing them loses nothing but comfort, so every access is
 * guarded (private windows, blocked storage).
 */
export interface Recent {
  asset: string; // asset ID
  mode: Mode;
  account: string; // account ID
}

export const MAX_RECENT = 8;

function read<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Without storage the choice lasts for this page only.
  }
}

/** A value of the organization's terminal space, saved as it changes. */
function useStored<T>(org: string, name: string, fallback: T): [T, (v: T) => void] {
  const key = `bastionos.terminal.${name}.${org}`;
  const [v, setV] = useState<T>(() => read(key, fallback));
  return [
    v,
    (next: T) => {
      setV(next);
      write(key, next);
    },
  ];
}

export function useRecent(org: string) {
  const [recent, set] = useStored<Recent[]>(org, 'recent', []);
  const add = (r: Recent) => {
    set([r, ...recent.filter((x) => !(x.asset === r.asset && x.mode === r.mode && x.account === r.account))].slice(0, MAX_RECENT));
  };
  return { recent, add };
}

export function useFavorites(org: string) {
  const [favs, set] = useStored<string[]>(org, 'favorites', []);
  const toggle = (asset: string) => {
    set(favs.includes(asset) ? favs.filter((x) => x !== asset) : [...favs, asset]);
  };
  return { favs, toggle };
}

/** The folders of the tree that are shut. */
export function useClosedNodes(org: string) {
  return useStored<string[]>(org, 'closed', []);
}

/** The mode and account a double click opens directly, by asset ID. */
export function useAutoConnect(org: string) {
  const [auto, set] = useStored<Record<string, { mode: Mode; account: string }>>(org, 'auto', {});
  const remember = (asset: string, choice: { mode: Mode; account: string } | null) => {
    const rest = Object.fromEntries(Object.entries(auto).filter(([k]) => k !== asset));
    set(choice ? { ...rest, [asset]: choice } : rest);
  };
  return { auto, remember };
}

/**
 * The shape of the split terminal space (layout and divider positions),
 * per user and organization, found again on the next visit. Sessions
 * themselves never survive a reload: only the shape comes back.
 */
export function useSavedSplit(user: string, org: string): [SavedSplit, (v: SavedSplit) => void] {
  const key = `bastionos.terminal.split.${user}.${org}`;
  const [v, setV] = useState<SavedSplit>(() => readSaved(read<unknown>(key, null)));
  return [
    v,
    (next: SavedSplit) => {
      setV(next);
      write(key, next);
    },
  ];
}
