// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type DragEvent, type ReactNode } from 'react';
import { NO_NODE, nodePaths, useCreateNode, useDeleteNode, useNodes, useUpdateNode, type Asset } from '../lib/inventory';
import { useDateFormat, useT } from '../lib/i18n';
import { folderCounts, folderRows, subtree } from '../lib/tree';
import { Icon, IconBtn } from './Icon';
import { Info } from './Info';
import { TabMenu } from './TabMenu';
import { ErrorLine } from './ui';

/** The choice that keeps the assets filed nowhere, in the address of the page. */
export const UNFILED = 'none';

/** What is being dragged on the page: assets to file, or a folder to move. */
export type Dragged = { kind: 'assets'; assets: readonly Asset[] } | { kind: 'folder'; id: string } | null;

/** The name of a folder, typed in place: Enter or a click elsewhere keeps it, Escape or nothing typed gives up. */
function NameField({ value, busy, refused, onDone }: { value: string; busy: boolean; /** The server refused the name: leaving the field gives up. */ refused: boolean; onDone: (name: string) => void }) {
  const t = useT();
  const [name, setName] = useState(value);
  const left = useRef(false);
  return (
    <input
      className="box tree-edit"
      autoFocus
      value={name}
      maxLength={128}
      readOnly={busy}
      aria-label={t('nodes.name')}
      onFocus={(e) => { e.target.select(); }}
      onChange={(e) => { setName(e.target.value); }}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === 'Enter') {
          e.preventDefault();
          if (!busy) onDone(name.trim());
        } else if (e.key === 'Escape') {
          left.current = true;
          onDone('');
        }
      }}
      onBlur={() => { if (!left.current && !busy) onDone(refused ? '' : name.trim()); }}
    />
  );
}

/** Picks a folder by typing a part of its path, or creates it when none has that name. */
export function FolderPick({ org, none, exclude, onPick }: { org: string; /** The entry that means no folder. */ none: string; exclude?: ReadonlySet<string>; onPick: (id: string, path: string) => void }) {
  const t = useT();
  const nodes = useNodes(org);
  const create = useCreateNode(org);
  const [q, setQ] = useState('');
  const typed = q.trim();
  const items = nodes.data?.items ?? [];
  const found = [...nodePaths(items).entries()]
    .filter(([id, path]) => !exclude?.has(id) && path.toLowerCase().includes(typed.toLowerCase()))
    .sort((a, b) => a[1].localeCompare(b[1]));
  const creatable = typed !== '' && !typed.includes('/') && !items.some((n) => !n.parent_id && n.name.toLowerCase() === typed.toLowerCase());
  const add = () => { create.mutate({ name: typed }, { onSuccess: (n) => { onPick(n.id, n.name); } }); };
  return (
    <div className="folder-pick">
      <input
        className="box"
        autoFocus
        value={q}
        maxLength={128}
        placeholder={t('tree.search')}
        aria-label={t('tree.search')}
        onChange={(e) => { setQ(e.target.value); }}
        onKeyDown={(e) => {
          if (e.key !== 'Enter' || typed === '' || create.isPending) return;
          e.preventDefault();
          const first = found[0];
          if (first) onPick(...first);
          else if (creatable) add();
        }}
      />
      <div className="folder-list">
        {typed === '' && (
          <button type="button" className="d" onClick={() => { onPick(NO_NODE, ''); }}>
            {none}
          </button>
        )}
        {found.map(([id, path]) => (
          <button key={id} type="button" title={path} onClick={() => { onPick(id, path); }}>
            <Icon id="folder" size={14} />
            <span>{path.replaceAll('/', ' / ')}</span>
          </button>
        ))}
        {creatable && (
          <button type="button" disabled={create.isPending} onClick={add}>
            <Icon id="newFolder" size={14} />
            <span>{t('nodes.create', { name: typed })}</span>
          </button>
        )}
      </div>
      {create.isError && <ErrorLine error={create.error} />}
    </div>
  );
}

/** A panel at the pointer, closed by Escape or a click elsewhere. */
function AtPointer({ x, y, label, onClose, children }: { x: number; y: number; label: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const away = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) onClose();
    };
    document.addEventListener('mousedown', away);
    return () => { document.removeEventListener('mousedown', away); };
  }, [onClose]);
  return (
    <div
      ref={ref}
      className="pop at-pointer"
      role="group"
      aria-label={label}
      style={{ left: Math.max(0, Math.min(x, window.innerWidth - 300)), top: Math.max(0, Math.min(y, window.innerHeight - 320)) }}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === 'Escape') onClose();
      }}
    >
      {children}
    </div>
  );
}

interface Naming {
  /** The folder renamed; absent for a new one. */
  id?: string;
  parent: string;
  value: string;
  /** Filed in the new folder once it exists. */
  assets?: readonly Asset[];
}

/**
 * The folders of the assets page: a click narrows the list; a drop files the
 * assets dragged, or moves the folder dragged; each folder is created,
 * renamed, moved and deleted in place.
 */
export function Folders({
  org,
  value,
  onChange,
  canWrite,
  total,
  dragged,
  onDragged,
  onFile,
}: {
  org: string;
  /** A folder, UNFILED, or '' for every asset. */
  value: string;
  onChange: (id: string) => void;
  canWrite: boolean;
  total: number | undefined;
  dragged: Dragged;
  onDragged: (d: Dragged) => void;
  onFile: (assets: readonly Asset[], node: string, path: string) => void;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const nodes = useNodes(org);
  const create = useCreateNode(org);
  const update = useUpdateNode(org);
  const del = useDeleteNode(org);
  const [touched, setOpen] = useState<ReadonlySet<string> | null>(null);
  const [q, setQ] = useState('');
  const [naming, setNaming] = useState<Naming | null>(null);
  const [menu, setMenu] = useState<{ id: string; x: number; y: number } | null>(null);
  const [moving, setMoving] = useState<{ id: string; x: number; y: number } | null>(null);
  const [over, setOver] = useState<string | null>(null);
  const items = nodes.data?.items ?? [];
  // A small tree starts unfolded, so that nothing in it is hidden.
  const open = touched ?? new Set(items.length <= 20 ? items.map((n) => n.id) : []);
  const rows = folderRows(items, open, value, q);
  const counts = folderCounts(items);
  const unfiled = total === undefined || !nodes.data ? undefined : Math.max(0, total - items.reduce((n, x) => n + (x.assets ?? 0), 0));
  const byId = new Map(items.map((n) => [n.id, n]));
  const error = create.error ?? update.error ?? del.error;

  const show = (id: string, on: boolean) => {
    const n = new Set(open);
    if (on) n.add(id);
    else n.delete(id);
    setOpen(n);
  };
  const clear = () => {
    create.reset();
    update.reset();
    del.reset();
  };
  const startNew = (parent: string, assets?: readonly Asset[]) => {
    clear();
    setQ('');
    if (parent) show(parent, true);
    setNaming({ parent, value: '', ...(assets ? { assets } : {}) });
  };
  const named = (name: string) => {
    if (!naming) return;
    if (name === '' || name === naming.value) {
      clear();
      setNaming(null);
      return;
    }
    const { id, parent, assets } = naming;
    if (id) update.mutate({ id, name }, { onSuccess: () => { setNaming(null); } });
    else {
      create.mutate(
        { name, ...(parent ? { parent_id: parent } : {}) },
        {
          onSuccess: (n) => {
            setNaming(null);
            if (assets) onFile(assets, n.id, n.name);
          },
        },
      );
    }
  };
  const move = (id: string, parent: string) => {
    clear();
    if ((byId.get(id)?.parent_id ?? NO_NODE) === parent) return;
    update.mutate({ id, parent_id: parent }, { onSuccess: () => { if (parent !== NO_NODE) show(parent, true); } });
  };

  // Where what is dragged may go: a folder, '' (every asset) for the top of
  // the tree, UNFILED for no folder, 'new' for a folder made on the spot.
  const accepts = (target: string): boolean => {
    if (!dragged) return false;
    if (dragged.kind === 'assets') {
      if (target === '') return false;
      if (target === 'new') return true;
      return dragged.assets.some((a) => (a.node_id ?? UNFILED) !== target);
    }
    if (target === UNFILED || target === 'new') return false;
    return (byId.get(dragged.id)?.parent_id ?? '') !== target && !subtree(items, dragged.id).has(target);
  };
  const drop = (target: string, path = '') => ({
    onDragOver: (e: DragEvent) => {
      if (!accepts(target)) {
        if (over !== null) setOver(null);
        return;
      }
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      if (over !== target) setOver(target);
    },
    onDrop: (e: DragEvent) => {
      if (!accepts(target) || !dragged) return;
      e.preventDefault();
      setOver(null);
      onDragged(null);
      if (dragged.kind === 'folder') move(dragged.id, target || NO_NODE);
      else if (target === 'new') startNew('', dragged.assets);
      else onFile(dragged.assets, target === UNFILED ? NO_NODE : target, path);
    },
  });
  const lit = (target: string) => (dragged && over === target ? ' drop' : '');

  // A folded folder opens when something is held over it.
  const folded = dragged && over !== null && rows.some((r) => r.id === over && r.hasChildren && !r.open) ? over : null;
  useEffect(() => {
    if (folded === null) return;
    const wait = setTimeout(() => { setOpen((o) => new Set(o).add(folded)); }, 600);
    return () => { clearTimeout(wait); };
  }, [folded]);

  const nameField = naming && <NameField key={naming.id ?? `new-${naming.parent}`} value={naming.value} busy={create.isPending || update.isPending} refused={create.isError || update.isError} onDone={named} />;
  const newRow = (depth: number) => (
    <div className="tree-row" style={{ paddingLeft: `${String(depth * 16)}px` }}>
      <span className="tree-fold" aria-hidden="true" />
      <Icon id="newFolder" size={15} />
      {nameField}
    </div>
  );
  const picked = menu ? byId.get(menu.id) : undefined;

  return (
    <nav
      className={`acct-tree folders${dragged ? ' dragging' : ''}`}
      aria-label={t('acct.tree')}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(null); }}
    >
      <div className="folders-head">
        <b>{t('acct.tree')}</b>
        <Info text={t('nodes.help')} />
      </div>
      {items.length > 8 && (
        <input className="box tree-q" value={q} maxLength={100} placeholder={t('tree.search')} aria-label={t('tree.search')} onChange={(e) => { setQ(e.target.value); }} />
      )}
      <div className={`tree-row${value === '' ? ' on' : ''}${lit('')}`} {...drop('')}>
        <span className="tree-fold" aria-hidden="true" />
        <Icon id="assets" size={15} />
        <button type="button" className="tree-name" aria-pressed={value === ''} onClick={() => { onChange(''); }}>
          {t('acct.allAssets')}
        </button>
        <span className="n">{total === undefined ? '' : fmt.number(total)}</span>
      </div>
      <div className={`tree-row${value === UNFILED ? ' on' : ''}${lit(UNFILED)}`} {...drop(UNFILED)}>
        <span className="tree-fold" aria-hidden="true" />
        <Icon id="min" size={15} />
        <button type="button" className="tree-name" aria-pressed={value === UNFILED} onClick={() => { onChange(UNFILED); }}>
          {t('nodes.unfiled')}
        </button>
        <span className="n">{unfiled === undefined ? '' : fmt.number(unfiled)}</span>
      </div>
      {rows.map((r) => (
        <div key={r.id} className="tree-item">
          <div
            className={`tree-row${value === r.id ? ' on' : ''}${lit(r.id)}`}
            style={{ paddingLeft: `${String(r.depth * 16)}px` }}
            draggable={canWrite && naming === null}
            onDragStart={(e) => {
              e.dataTransfer.effectAllowed = 'move';
              e.dataTransfer.setData('text/plain', r.path);
              onDragged({ kind: 'folder', id: r.id });
            }}
            onDragEnd={() => { onDragged(null); setOver(null); }}
            onContextMenu={canWrite ? (e) => { e.preventDefault(); setMenu({ id: r.id, x: e.clientX, y: e.clientY }); } : undefined}
            {...drop(r.id, r.path)}
          >
            {r.hasChildren ? (
              <button type="button" className="tree-fold" aria-expanded={r.open} aria-label={t(r.open ? 'tree.fold' : 'tree.unfold', { name: r.name })} disabled={r.forced} onClick={() => { show(r.id, !r.open); }}>
                <Icon id={r.open ? 'down' : 'right'} size={12} />
              </button>
            ) : (
              <span className="tree-fold" aria-hidden="true" />
            )}
            <Icon id="folder" size={15} />
            {naming?.id === r.id ? (
              nameField
            ) : (
              <>
                <button type="button" className={`tree-name${r.match ? ' hit' : ''}`} aria-pressed={value === r.id} title={r.path} onClick={() => { clear(); onChange(r.id); }}>
                  {r.name}
                </button>
                <span className="n">{fmt.number(counts.get(r.id) ?? 0)}</span>
                {canWrite && (
                  <IconBtn
                    id="more"
                    size={14}
                    className="tree-more"
                    label={t('nodes.actions', { name: r.name })}
                    aria-haspopup="menu"
                    onClick={(e) => {
                      const b = e.currentTarget.getBoundingClientRect();
                      setMenu({ id: r.id, x: b.left, y: b.bottom });
                    }}
                  />
                )}
              </>
            )}
          </div>
          {naming && !naming.id && naming.parent === r.id && newRow(r.depth + 1)}
        </div>
      ))}
      {q.trim() !== '' && rows.length === 0 && <p className="f pad">{t('tree.none')}</p>}
      {naming && !naming.id && naming.parent === '' && newRow(0)}
      {canWrite && !(naming && !naming.id) && (
        <div className={`tree-row tree-new${lit('new')}`} {...drop('new')}>
          <span className="tree-fold" aria-hidden="true" />
          <Icon id="newFolder" size={15} />
          <button type="button" className="tree-name" onClick={() => { startNew(''); }}>
            {t('nodes.new')}
          </button>
        </div>
      )}
      {error && <ErrorLine error={error} />}
      {menu && picked && (
        <TabMenu
          label={t('nodes.actions', { name: picked.name })}
          x={menu.x}
          y={menu.y}
          onClose={() => { setMenu(null); }}
          items={[
            { label: t('nodes.sub'), run: () => { startNew(picked.id); } },
            { label: t('nodes.rename'), run: () => { clear(); setNaming({ id: picked.id, parent: picked.parent_id ?? '', value: picked.name }); } },
            { label: t('nodes.moveTo'), run: () => { setMoving(menu); } },
            // Only an empty folder no rule names can go: the server refuses the others.
            { label: t('common.delete'), sep: true, run: () => { clear(); del.mutate(picked.id, { onSuccess: () => { if (value === picked.id) onChange(''); } }); } },
          ]}
        />
      )}
      {moving && (
        <AtPointer x={moving.x} y={moving.y} label={t('nodes.moveTo')} onClose={() => { setMoving(null); }}>
          <FolderPick org={org} none={t('nodes.top')} exclude={subtree(items, moving.id)} onPick={(parent) => { setMoving(null); move(moving.id, parent); }} />
        </AtPointer>
      )}
    </nav>
  );
}
