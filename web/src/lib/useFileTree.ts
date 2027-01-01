// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useRef, useState } from 'react';
import { join, parentOf, sortEntries, topmost, type FileEntry, type Listing, type SortKey } from './files';

/** A line of a file tree. */
export interface FileRow {
  path: string;
  level: number;
  entry: FileEntry;
}

/**
 * One side of the file browser: the folder it is in, the folders opened in
 * place under it, and what is selected. Folders are read when opened.
 */
export function useFileTree(onError: (e: unknown) => void) {
  const [at, setAt] = useState('');
  const [dirs, setDirs] = useState<ReadonlyMap<string, Listing>>(new Map());
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  /** The row the keyboard is on. */
  const [cursor, setCursor] = useState('');
  const [sort, setSort] = useState<{ key: SortKey; down: boolean }>({ key: 'name', down: false });
  const [filter, setFilter] = useState('');
  const [hidden, setHidden] = useState(false);
  const [busy, setBusy] = useState(false);
  const read = useRef(0);

  const store = (l: Listing, path: string) => { setDirs((d) => new Map(d).set(path, l)); };

  /** Goes into the folder path once it is read; false when it cannot be. */
  const go = async (list: (p: string) => Promise<Listing>, path: string, quiet = false): Promise<boolean> => {
    const n = ++read.current;
    setBusy(true);
    try {
      const l = await list(path);
      if (n !== read.current) return true;
      setDirs(new Map([[path, l]]));
      setOpen(new Set());
      setPicked(new Set());
      setCursor('');
      setFilter('');
      setAt(path);
      return true;
    } catch (e) {
      if (n === read.current && !quiet) onError(e);
      return false;
    } finally {
      if (n === read.current) setBusy(false);
    }
  };

  /** Opens or closes a folder in place. */
  const toggle = async (list: (p: string) => Promise<Listing>, path: string, on = !open.has(path)) => {
    if (!on) {
      setOpen((o) => new Set([...o].filter((x) => x !== path)));
      return;
    }
    try {
      store(await list(path), path);
      setOpen((o) => new Set(o).add(path));
    } catch (e) {
      onError(e);
    }
  };

  /** Reads again the folder path, if it is on screen; without path, all that are. */
  const refresh = async (list: (p: string) => Promise<Listing>, path?: string) => {
    const n = read.current;
    for (const p of path === undefined ? [at, ...open] : [path]) {
      if (p !== at && !open.has(p)) continue;
      try {
        const l = await list(p);
        if (n !== read.current) return;
        store(l, p);
      } catch (e) {
        // A folder opened in place may be gone: it closes.
        if (p === at) onError(e);
        else setOpen((o) => new Set([...o].filter((x) => x !== p)));
      }
    }
  };

  const rows = useMemo(() => {
    const out: FileRow[] = [];
    const wanted = filter.trim().toLowerCase();
    const seen = new Set<string>();
    const walk = (dir: string, level: number) => {
      if (seen.has(dir)) return;
      seen.add(dir);
      for (const entry of sortEntries(dirs.get(dir)?.entries ?? [], sort.key, sort.down)) {
        if (!hidden && entry.name.startsWith('.')) continue;
        const path = join(dir, entry.name);
        if (wanted === '' || entry.name.toLowerCase().includes(wanted)) out.push({ path, level, entry });
        if (entry.dir && open.has(path)) walk(path, level + 1);
      }
    };
    if (at !== '') walk(at, 0);
    return out;
  }, [at, dirs, open, sort, filter, hidden]);

  // What is selected and still there, without what a selected folder holds.
  const chosen = useMemo(() => {
    const top = new Set(topmost(picked));
    return rows.filter((r) => top.has(r.path));
  }, [rows, picked]);

  return {
    at, dirs, open, picked, cursor, sort, filter, hidden, busy, rows, chosen,
    go, toggle, refresh, setPicked, setCursor, setFilter, setHidden,
    sortBy: (key: SortKey) => { setSort((s) => ({ key, down: s.key === key && !s.down })); },
    /** The folder a drop on row reaches: the row's, or the one that holds it. */
    folderOf: (row: FileRow | undefined) => (row ? (row.entry.dir ? row.path : parentOf(row.path)) : at),
  };
}

export type FileTree = ReturnType<typeof useFileTree>;
