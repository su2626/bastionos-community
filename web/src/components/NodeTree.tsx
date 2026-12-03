// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useNodes } from '../lib/inventory';
import { useT } from '../lib/i18n';
import { folderRows } from '../lib/tree';

/**
 * The node (folder) tree: folded, with a search box, so that it stays usable
 * with hundreds of folders. A click on a name selects a node, which stands
 * for itself and its sub-nodes; the first entry selects every asset. With
 * `picked` and `onPick`, each folder also has a box that picks it whole.
 */
export function NodeTree({
  org,
  value,
  onChange,
  picked,
  onPick,
  allLabel,
  hideAll,
}: {
  org: string;
  value: string;
  onChange: (id: string) => void;
  picked?: readonly string[];
  onPick?: (id: string, on: boolean) => void;
  allLabel?: string;
  /** Without the "every asset" row, for pickers where it means nothing. */
  hideAll?: boolean;
}) {
  const t = useT();
  const nodes = useNodes(org);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [q, setQ] = useState('');
  const rows = folderRows(nodes.data?.items ?? [], open, value, q);
  const toggle = (id: string) => {
    setOpen((o) => {
      const n = new Set(o);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  };
  return (
    <nav className="acct-tree" aria-label={t('acct.tree')}>
      {(nodes.data?.items.length ?? 0) > 8 && (
        <input
          className="box tree-q"
          value={q}
          maxLength={100}
          placeholder={t('tree.search')}
          aria-label={t('tree.search')}
          onChange={(e) => { setQ(e.target.value); }}
        />
      )}
      {!hideAll && (
        <button type="button" className={value === '' ? 'on' : ''} aria-pressed={value === ''} onClick={() => { onChange(''); }}>
          {allLabel ?? t('acct.allAssets')}
        </button>
      )}
      {rows.map((r) => (
        <div key={r.id} className="tree-row" style={{ paddingLeft: `${String(4 + r.depth * 14)}px` }}>
          {r.hasChildren ? (
            <button
              type="button"
              className="tree-fold"
              aria-expanded={r.open}
              aria-label={t(r.open ? 'tree.fold' : 'tree.unfold', { name: r.name })}
              disabled={r.forced}
              onClick={() => { toggle(r.id); }}
            >
              {r.open ? '▾' : '▸'}
            </button>
          ) : (
            <span className="tree-fold" aria-hidden="true" />
          )}
          {onPick && (
            <input
              type="checkbox"
              aria-label={t('tree.pick', { path: r.path })}
              checked={picked?.includes(r.id) ?? false}
              onChange={(e) => { onPick(r.id, e.target.checked); }}
            />
          )}
          <button
            type="button"
            className={`tree-name${value === r.id ? ' on' : ''}${r.match ? ' hit' : ''}`}
            aria-pressed={value === r.id}
            title={r.path}
            onClick={() => { onChange(r.id); }}
          >
            {r.name}
          </button>
        </div>
      ))}
      {q.trim() !== '' && rows.length === 0 && <p className="f pad">{t('tree.none')}</p>}
    </nav>
  );
}
