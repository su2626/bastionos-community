// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useLayoutEffect, useRef, useState, type DragEvent, type KeyboardEvent, type MouseEvent, type ReactNode } from 'react';
import { kindOfFile, parentOf, type FileKind, type SortKey } from '../lib/files';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import type { FileRow, FileTree } from '../lib/useFileTree';
import { Icon, IconBtn } from './Icon';
import type { IconId } from './icons';

const KIND_ICON: Record<FileKind, IconId> = { dir: 'folder', archive: 'fileZip', image: 'fileImage', code: 'fileCode', config: 'fileConf', text: 'fileText' };
const COLUMNS: readonly [SortKey, Key, string][] = [
  ['name', 'files.name', ''],
  ['size', 'files.size', 'num'],
  ['mtime', 'files.modified', 'fp-date'],
];
const ROW = 28;
/** Rows drawn beyond what shows, on each side. */
const BEYOND = 12;

/** « 2026-12-30 21:40 », in the user's time. */
function stamp(iso: string): string {
  const d = new Date(iso);
  if (iso === '' || Number.isNaN(d.getTime())) return '';
  const two = (n: number) => String(n).padStart(2, '0');
  return `${String(d.getFullYear())}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}

/** A name being typed: Enter or leaving the field keeps it, Escape does not. */
function NameField({ value, label, onDone }: { value: string; label: string; onDone: (name: string | null) => void }) {
  const over = useRef(false);
  const end = (name: string | null) => {
    if (over.current) return;
    over.current = true;
    onDone(name);
  };
  return (
    <input
      autoFocus
      className="fp-name"
      defaultValue={value}
      aria-label={label}
      maxLength={255}
      spellCheck={false}
      onFocus={(e) => { e.target.setSelectionRange(0, value.lastIndexOf('.') > 0 ? value.lastIndexOf('.') : value.length); }}
      onBlur={(e) => { end(e.target.value.trim()); }}
      onClick={(e) => { e.stopPropagation(); }}
      onDoubleClick={(e) => { e.stopPropagation(); }}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === 'Enter') end(e.currentTarget.value.trim());
        if (e.key === 'Escape') end(null);
      }}
    />
  );
}

/** The path as links to each folder; a click beside them, or on the pencil, types it. */
function PathBar({ at, top, onGo, typed }: { at: string; top: string; onGo: (path: string) => void; typed: boolean }) {
  const t = useT();
  const [typing, setTyping] = useState(false);
  const names = at.split('/').filter(Boolean);
  if (typing)
    return (
      <form
        className="fp-type"
        onSubmit={(e) => {
          e.preventDefault();
          const p = (new FormData(e.currentTarget).get('path') as string).trim();
          setTyping(false);
          if (p !== at) onGo(p);
        }}
      >
        <input autoFocus name="path" defaultValue={at} aria-label={t('files.path')} maxLength={4096} spellCheck={false}
          onFocus={(e) => { e.target.select(); }}
          onBlur={() => { setTyping(false); }}
          onKeyDown={(e) => { if (e.key === 'Escape') setTyping(false); }}
        />
      </form>
    );
  return (
    <nav className="fp-crumbs" aria-label={t('files.path')} onClick={(e) => { if (typed && e.target === e.currentTarget) setTyping(true); }}>
      <button type="button" onClick={() => { onGo('/'); }}>{top}</button>
      {names.map((n, i) => {
        const path = `/${names.slice(0, i + 1).join('/')}`;
        return (
          <span key={path}>
            {(i > 0 || top !== '/') && <span className="f">/</span>}
            <button type="button" aria-current={path === at ? 'location' : undefined} onClick={() => { onGo(path); }}>{n}</button>
          </span>
        );
      })}
      {typed && <IconBtn id="edit" size={13} label={t('files.path')} onClick={() => { setTyping(true); }} />}
    </nav>
  );
}

export interface FilePaneProps {
  /** The name of the pane for screen readers. */
  label: string;
  title: ReactNode;
  tools: ReactNode;
  tree: FileTree;
  /** What the first folder of the path is called. */
  top: string;
  /** Whether the server's rights are shown, and a path can be typed. */
  server?: boolean;
  onGo: (path: string) => void;
  onToggle: (path: string, on?: boolean) => void;
  /** A double click or Enter on a row. */
  onOpen: (row: FileRow) => void;
  onMenu: (x: number, y: number) => void;
  onDelete?: (() => void) | undefined;
  onRename?: (() => void) | undefined;
  /** The row whose name is typed; '' for a new folder. */
  naming: string | null;
  onNamed: (name: string | null) => void;
  /** A drag of rows starts here. */
  onDragRows: (e: DragEvent, rows: readonly FileRow[]) => void;
  /** Whether what is dragged may be dropped here. */
  accepts: (e: DragEvent) => boolean;
  onDropAt: (e: DragEvent, folder: string) => void;
  /** Shown instead of the rows. */
  blank?: ReactNode;
  note?: string | undefined;
}

/** One side of the file browser: a folder, those opened in place under it, and what is selected. */
export function FilePane({ label, title, tools, tree, top, server = false, onGo, onToggle, onOpen, onMenu, onDelete, onRename, naming, onNamed, onDragRows, accepts, onDropAt, blank, note }: FilePaneProps) {
  const t = useT();
  const fmt = useDateFormat();
  const { rows, picked, chosen, at, cursor } = tree;
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 600 });
  // Where a drop would go: a folder on screen, or the pane's own.
  const [over, setOver] = useState<string | null>(null);

  const drawn = blank === undefined;
  useLayoutEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver !== 'function') return;
    const seen = new ResizeObserver(() => { setView({ top: el.scrollTop, height: el.clientHeight }); });
    seen.observe(el);
    return () => { seen.disconnect(); };
  }, [drawn]);

  const from = Math.max(0, Math.floor(view.top / ROW) - BEYOND);
  const to = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + BEYOND);
  const index = (path: string) => rows.findIndex((r) => r.path === path);
  const uid = useId();
  const id = (path: string) => `${uid}-${String(index(path))}`;

  const only = (path: string) => {
    tree.setPicked(new Set([path]));
    tree.setCursor(path);
  };
  const upTo = (path: string) => {
    const a = Math.max(0, index(cursor));
    const b = index(path);
    tree.setPicked(new Set(rows.slice(Math.min(a, b), Math.max(a, b) + 1).map((r) => r.path)));
  };
  const flip = (path: string) => {
    const next = new Set(picked);
    if (!next.delete(path)) next.add(path);
    tree.setPicked(next);
    tree.setCursor(path);
  };
  const pick = (e: MouseEvent, path: string) => {
    if (e.shiftKey && cursor !== '') upTo(path);
    else if (e.ctrlKey || e.metaKey) flip(path);
    else only(path);
  };
  const move = (i: number) => {
    const r = rows[Math.max(0, Math.min(rows.length - 1, i))];
    const el = box.current;
    if (!r || !el) return;
    only(r.path);
    const y = index(r.path) * ROW;
    if (y < el.scrollTop) el.scrollTop = y;
    else if (y + 2 * ROW > el.scrollTop + el.clientHeight) el.scrollTop = y + 2 * ROW - el.clientHeight;
  };
  const keys = (e: KeyboardEvent) => {
    const i = index(cursor);
    const row = rows[i];
    const page = Math.max(1, Math.floor(view.height / ROW) - 2);
    const steps: Record<string, number> = { ArrowDown: i + 1, ArrowUp: Math.max(0, i - 1), PageDown: i + page, PageUp: i - page, Home: 0, End: rows.length - 1 };
    const step = steps[e.key];
    if (e.altKey) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a') tree.setPicked(new Set(rows.map((r) => r.path)));
    else if (e.ctrlKey || e.metaKey) return;
    else if (step !== undefined) move(step);
    else if (e.key === 'ArrowRight' && row?.entry.dir && !tree.open.has(row.path)) onToggle(row.path, true);
    else if (e.key === 'ArrowLeft' && row && tree.open.has(row.path)) onToggle(row.path, false);
    else if (e.key === 'ArrowLeft' && row && row.level > 0) move(index(parentOf(row.path)));
    else if (e.key === 'Enter' && row) onOpen(row);
    else if (e.key === ' ' && row) flip(row.path);
    else if (e.key === 'Backspace' && at !== '/') onGo(parentOf(at));
    else if (e.key === 'F2' && onRename && chosen.length === 1) onRename();
    else if (e.key === 'Delete' && onDelete && chosen.length > 0) onDelete();
    else if ((e.key === 'ContextMenu' || (e.key === 'F10' && e.shiftKey)) && row && box.current) {
      const r = box.current.getBoundingClientRect();
      onMenu(r.left + 60, r.top + (i + 2) * ROW - box.current.scrollTop);
    } else return;
    e.preventDefault();
    e.stopPropagation();
  };

  const drop = (folder: string) => ({
    onDragOver: (e: DragEvent) => {
      if (!accepts(e)) return;
      e.preventDefault();
      e.stopPropagation();
      e.dataTransfer.dropEffect = 'copy';
      if (over !== folder) setOver(folder);
    },
    onDrop: (e: DragEvent) => {
      if (!accepts(e)) return;
      e.preventDefault();
      e.stopPropagation();
      setOver(null);
      onDropAt(e, folder);
    },
  });

  const selected = chosen.reduce((n, r) => n + (r.entry.dir ? 0 : r.entry.size), 0);
  const shown = tree.dirs.get(at);
  return (
    <section
      className={`fp${server ? ' fp-server' : ''}`}
      aria-label={label}
      {...drop(at)}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(null); }}
    >
      <div className="ws-pane-head">
        {title}
        <span className="end fp-tools">{tools}</span>
      </div>
      <div className="fp-path">
        <IconBtn id="parent" size={14} label={t('files.up')} disabled={at === '/' || at === ''} onClick={() => { onGo(parentOf(at)); }} />
        {blank === undefined && (
          <>
            <PathBar at={at} top={top} typed={server} onGo={onGo} />
            <label className="fp-find">
              <Icon id="inspect" size={14} />
              <input type="search" value={tree.filter} placeholder={t('files.filter')} aria-label={t('files.filter')} maxLength={200} onChange={(e) => { tree.setFilter(e.target.value); }} />
            </label>
          </>
        )}
      </div>
      {blank !== undefined ? (
        <div className={`fp-blank${over !== null ? ' drop' : ''}`}>{blank}</div>
      ) : (
        <>
          <div className="fp-head">
            {COLUMNS.map(([key, name, cls]) => (
              <button key={key} type="button" className={cls} aria-pressed={tree.sort.key === key} onClick={() => { tree.sortBy(key); }}>
                <span className="cap">{t(name)}</span>
                {tree.sort.key === key && <Icon id={tree.sort.down ? 'down' : 'upChevron'} size={11} />}
              </button>
            ))}
            {server && <span className="fp-mode cap">{t('files.mode')}</span>}
          </div>
          <div
            ref={box}
            className={`fp-rows${over === at ? ' drop' : ''}`}
            role="tree"
            aria-label={label}
            aria-multiselectable="true"
            aria-busy={tree.busy}
            aria-activedescendant={cursor !== '' && index(cursor) >= from && index(cursor) < to ? id(cursor) : undefined}
            tabIndex={0}
            onKeyDown={keys}
            onScroll={(e) => { setView({ top: e.currentTarget.scrollTop, height: e.currentTarget.clientHeight }); }}
            onClick={(e) => { if (e.target === e.currentTarget) tree.setPicked(new Set()); }}
          >
            {naming === '' && (
              <div className="fp-row">
                <span className="fp-cell">
                  <span className="fp-fold" />
                  <span className="fk fk-dir"><Icon id="folder" /></span>
                  <NameField value="" label={t('files.newDirName')} onDone={onNamed} />
                </span>
              </div>
            )}
            <div className="fp-space" style={{ height: from * ROW }} />
            {rows.slice(from, to).map((r, i) => {
              const { entry, path } = r;
              const kind = kindOfFile(entry);
              const on = picked.has(path);
              const folder = tree.folderOf(r);
              return (
                <div
                  key={path}
                  id={`${uid}-${String(from + i)}`}
                  role="treeitem"
                  aria-level={r.level + 1}
                  aria-selected={on}
                  aria-expanded={entry.dir ? tree.open.has(path) : undefined}
                  className={`fp-row${on ? ' sel' : ''}${path === cursor ? ' at' : ''}${over === path ? ' drop' : ''}${entry.name.startsWith('.') ? ' hid' : ''}`}
                  draggable={naming !== path}
                  onClick={(e) => { pick(e, path); }}
                  onDoubleClick={() => { onOpen(r); }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    if (!on) only(path);
                    onMenu(e.clientX, e.clientY);
                  }}
                  onDragStart={(e) => {
                    e.stopPropagation();
                    if (!on) only(path);
                    onDragRows(e, on ? chosen : [r]);
                  }}
                  {...drop(folder)}
                >
                  <span className="fp-cell">
                    {Array.from({ length: r.level }, (_, n) => <span key={n} className="fp-guide" />)}
                    {entry.dir ? (
                      <span className="fp-fold" aria-hidden="true" onDoubleClick={(e) => { e.stopPropagation(); }} onClick={(e) => { e.stopPropagation(); onToggle(path); }}>
                        <Icon id={tree.open.has(path) ? 'down' : 'right'} size={12} />
                      </span>
                    ) : (
                      <span className="fp-fold" />
                    )}
                    <span className={`fk fk-${kind}`}><Icon id={KIND_ICON[kind]} /></span>
                    {naming === path ? (
                      <NameField value={entry.name} label={t('files.newName', { name: entry.name })} onDone={onNamed} />
                    ) : (
                      <span className="fp-text" title={entry.name}>
                        {entry.name}
                        {entry.link && <span className="f"> @</span>}
                      </span>
                    )}
                  </span>
                  <span className="num d">{entry.dir ? '' : fmt.size(entry.size)}</span>
                  <span className="fp-date d">{stamp(entry.mtime)}</span>
                  {server && <span className="fp-mode f">{entry.mode.replace(/^L/, 'l')}</span>}
                </div>
              );
            })}
            <div className="fp-space" style={{ height: (rows.length - to) * ROW }} />
            {rows.length === 0 && shown && naming !== '' && <p className="fp-none f">{t(tree.filter.trim() === '' ? 'files.empty' : 'files.noMatch')}</p>}
          </div>
          <div className="fp-foot f">
            {chosen.length > 0 ? (
              <>
                <span>{t('files.selected', { n: chosen.length })}</span>
                {selected > 0 && <span className="d">{fmt.size(selected)}</span>}
              </>
            ) : (
              shown && <span>{t('files.items', { n: rows.length })}</span>
            )}
            {shown?.truncated && <span>{t('files.truncated')}</span>}
            {note && <span className="end">{note}</span>}
          </div>
        </>
      )}
    </section>
  );
}
