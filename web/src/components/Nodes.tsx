// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { NO_NODE, nodePaths, useCreateNode, useDeleteNode, useNodes, useUpdateNode, type Node } from '../lib/inventory';
import { useT } from '../lib/i18n';
import { DeleteButton, ErrorLine, Loading } from './ui';

/** The ids of node and of every node below it: not valid as its new parent. */
function subtree(nodes: readonly Node[], id: string): Set<string> {
  const out = new Set([id]);
  let grown = true;
  while (grown) {
    grown = false;
    for (const n of nodes) {
      if (n.parent_id && out.has(n.parent_id) && !out.has(n.id)) {
        out.add(n.id);
        grown = true;
      }
    }
  }
  return out;
}

function ParentSelect({
  id,
  value,
  onChange,
  paths,
  exclude,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  paths: [string, string][];
  exclude?: Set<string>;
}) {
  const t = useT();
  return (
    <select id={id} className="box" value={value} onChange={(e) => { onChange(e.target.value); }}>
      <option value="">{t('nodes.top')}</option>
      {paths
        .filter(([nid]) => !exclude?.has(nid))
        .map(([nid, path]) => (
          <option key={nid} value={nid}>
            {path}
          </option>
        ))}
    </select>
  );
}

/** Renames or moves one node. */
function EditNode({ org, node, nodes, paths, onDone }: { org: string; node: Node; nodes: readonly Node[]; paths: [string, string][]; onDone: () => void }) {
  const t = useT();
  const update = useUpdateNode(org);
  const [name, setName] = useState(node.name);
  const [parent, setParent] = useState(node.parent_id ?? '');
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const body = {
      ...(name.trim() !== node.name ? { name: name.trim() } : {}),
      ...(parent !== (node.parent_id ?? '') ? { parent_id: parent || NO_NODE } : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone();
      return;
    }
    update.mutate({ id: node.id, ...body }, { onSuccess: onDone });
  };
  return (
    <form className="form" onSubmit={submit} aria-label={t('nodes.edit', { name: node.name })}>
      <label htmlFor={`en-name-${node.id}`} className="d">
        {t('assets.name')}
      </label>
      <input id={`en-name-${node.id}`} className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor={`en-parent-${node.id}`} className="d">
        {t('nodes.parent')}
      </label>
      <ParentSelect id={`en-parent-${node.id}`} value={parent} onChange={setParent} paths={paths} exclude={subtree(nodes, node.id)} />
      {update.isError && (
        <div className="full">
          <ErrorLine error={update.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={update.isPending}>
          {t('common.save')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/**
 * The node tree of an organization: create, rename, move and delete the
 * nodes (folders) assets are filed in. A node is deleted only when empty
 * and named by no access policy.
 */
export function NodesPanel({ org, onClose }: { org: string; onClose: () => void }) {
  const t = useT();
  const nodes = useNodes(org);
  const create = useCreateNode(org);
  const del = useDeleteNode(org);
  const [name, setName] = useState('');
  const [parent, setParent] = useState('');
  const [editing, setEditing] = useState<string | null>(null);
  const items = nodes.data?.items ?? [];
  const paths = [...nodePaths(items).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const byId = new Map(items.map((n) => [n.id, n]));

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    create.mutate(
      { name: name.trim(), ...(parent ? { parent_id: parent } : {}) },
      {
        onSuccess: () => {
          setName('');
        },
      },
    );
  };

  return (
    <section className="pn" aria-label={t('nodes.title')}>
      <div className="sec">
        <b>{t('nodes.title')}</b> {items.length}
        <button type="button" className="btn" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
      <p className="f">{t('nodes.help')}</p>
      {nodes.isPending ? (
        <Loading />
      ) : nodes.isError ? (
        <ErrorLine error={nodes.error} />
      ) : (
        <table>
          <tbody>
            {paths.length === 0 && (
              <tr>
                <td className="empty">{t('nodes.none')}</td>
              </tr>
            )}
            {paths.map(([id, path]) => {
              const n = byId.get(id);
              if (!n) return null;
              return (
                <tr key={id}>
                  <td className="tag">
                    {editing === id ? <EditNode org={org} node={n} nodes={items} paths={paths} onDone={() => { setEditing(null); }} /> : path}
                  </td>
                  <td className="num">
                    {editing !== id && (
                      <span className="actions">
                        <button type="button" className="btn" onClick={() => { setEditing(id); }}>
                          {t('nodes.rename')}
                        </button>
                        <DeleteButton
                          label={t('common.delete')}
                          confirm={t('nodes.deleteConfirm', { name: n.name })}
                          busy={del.isPending}
                          onDelete={() => { del.mutate(id); }}
                        />
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {del.isError && <ErrorLine error={del.error} />}
      <form className="form pad-top" onSubmit={submit} aria-label={t('nodes.new')}>
        <label htmlFor="nn-name" className="d">
          {t('nodes.new')}
        </label>
        <input id="nn-name" className="box" required maxLength={128} placeholder={t('nodes.placeholder')} value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor="nn-parent" className="d">
          {t('nodes.parent')}
        </label>
        <ParentSelect id="nn-parent" value={parent} onChange={setParent} paths={paths} />
        {create.isError && (
          <div className="full">
            <ErrorLine error={create.error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={create.isPending}>
            + {t('common.create')}
          </button>
        </div>
      </form>
    </section>
  );
}
