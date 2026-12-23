// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { useDebounced } from '../lib/debounce';
import { useT } from '../lib/i18n';
import { nodePaths, pushCounts, useApplyTemplate, useAssets, useAssetTags, useNodes, type AccountTemplate, type AssetFilter } from '../lib/inventory';
import { NodeTree } from './NodeTree';
import { TagChips, TagInput } from './Tags';
import { ErrorLine, Loading } from './ui';


// What the API takes in one call (AccountTemplateApply).
const MAX_NODES = 100;
const MAX_ASSETS = 1000;

/**
 * Gives a reusable account to folders and assets, at the scale of hundreds
 * of each: the folder tree on the left (a box picks a folder whole, sub-
 * folders included), the assets of the folder browsed on the right, found
 * by name, address or tag and shown 50 at a time, and what is picked at the
 * bottom, where it can be checked and trimmed before it is sent.
 */
export function AssignTemplate({ org, template, onClose }: { org: string; template: AccountTemplate; onClose: () => void }) {
  const t = useT();
  const nodes = useNodes(org);
  const tagList = useAssetTags(org, org !== '');
  const apply = useApplyTemplate(org);
  const [browse, setBrowse] = useState('');
  const [q, setQ] = useState('');
  const [tags, setTags] = useState<string[]>([]);
  const [cursors, setCursors] = useState<string[]>([]);
  const [pickedNodes, setPickedNodes] = useState<string[]>([]);
  // Names kept with the ids, since a picked asset may be on another page.
  const [pickedAssets, setPickedAssets] = useState<ReadonlyMap<string, string>>(new Map());
  const [showPicked, setShowPicked] = useState(false);
  const debounced = useDebounced(q.trim(), 250);
  const filter: AssetFilter = {
    status: 'active',
    ...(debounced ? { q: debounced } : {}),
    ...(browse ? { node_id: browse } : {}),
    ...(tags.length ? { tags } : {}),
    ...(cursors.length ? { cursor: cursors[cursors.length - 1] ?? '' } : {}),
  };
  const assets = useAssets(org, filter);
  const page = assets.data?.items ?? [];
  const next = assets.data?.next_cursor;
  const paths = nodePaths(nodes.data?.items ?? []);
  const reset = () => { setCursors([]); };
  const total = pickedNodes.length + pickedAssets.size;

  const pickNode = (id: string, on: boolean) => {
    setPickedNodes((p) => (on ? (p.includes(id) || p.length >= MAX_NODES ? p : [...p, id]) : p.filter((x) => x !== id)));
  };
  const pickAssets = (list: readonly { id: string; name: string }[], on: boolean) => {
    setPickedAssets((p) => {
      const n = new Map(p);
      for (const a of list) {
        if (!on) n.delete(a.id);
        else if (n.size < MAX_ASSETS) n.set(a.id, a.name);
      }
      return n;
    });
  };
  // A picked folder takes the assets below it: they show as picked, through it.
  const parentOf = new Map((nodes.data?.items ?? []).map((n) => [n.id, n.parent_id]));
  const coveredBy = (node: string | undefined): string | undefined => {
    for (let n = node, i = 0; n && i < 64; n = parentOf.get(n), i++) if (pickedNodes.includes(n)) return n;
    return undefined;
  };
  const free = page.filter((a) => !coveredBy(a.node_id));
  const pageAll = free.length > 0 && free.every((a) => pickedAssets.has(a.id));
  const counts = (apply.data?.items ?? []).reduce<Record<string, number>>((m, r) => ({ ...m, [r.outcome]: (m[r.outcome] ?? 0) + 1 }), {});
  const pushes = pushCounts(apply.data?.items ?? []);

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    apply.mutate(
      { id: template.id, body: { ...(pickedNodes.length ? { nodes: pickedNodes } : {}), ...(pickedAssets.size ? { assets: [...pickedAssets.keys()] } : {}) } },
      { onSuccess: () => { setPickedNodes([]); setPickedAssets(new Map()); setShowPicked(false); } },
    );
  };
  const title = t('acct.apply', { name: template.name });
  return (
    <div className="overlay" onClick={onClose}>
      <form
        className="dialog assign"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onSubmit={submit}
        onClick={(e) => { e.stopPropagation(); }}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.stopPropagation();
            onClose();
          }
        }}
      >
        <div className="dialog-head">
          <b>{title}</b>
          <span className="f">{t('acct.applyHint', { user: template.username })}</span>
          <button type="button" className="x" aria-label={t('common.close')} onClick={onClose}>
            ×
          </button>
        </div>
        <div className="assign-body">
          <NodeTree org={org} value={browse} onChange={(id) => { setBrowse(id); reset(); }} picked={pickedNodes} onPick={pickNode} />
          <div className="assign-main">
            <div className="filter">
              <span aria-hidden="true">/</span>
              <input
                value={q}
                maxLength={200}
                placeholder={t('assign.search')}
                aria-label={t('assign.search')}
                onChange={(e) => { setQ(e.target.value); reset(); }}
              />
              <TagInput
                label={t('tags.filter')}
                suggestions={(tagList.data?.items ?? []).map((c) => c.tag).filter((c) => !tags.includes(c))}
                onAdd={(tag) => { if (!tags.includes(tag)) { setTags([...tags, tag]); reset(); } }}
              />
              <TagChips tags={tags} onRemove={(tag) => { setTags(tags.filter((x) => x !== tag)); reset(); }} />
            </div>
            {assets.isError && <ErrorLine error={assets.error} />}
            {assets.isPending ? (
              <Loading />
            ) : (
              <div className="wrap assign-list">
                <table>
                  <thead>
                    <tr>
                      <th className="pick">
                        <input
                          type="checkbox"
                          aria-label={t('assign.page')}
                          title={t('assign.page')}
                          checked={pageAll}
                          disabled={free.length === 0}
                          onChange={(e) => { pickAssets(free, e.target.checked); }}
                        />
                      </th>
                      <th>{t('assets.name')}</th>
                      <th>{t('assets.address')}</th>
                      <th>{t('assets.node')}</th>
                      <th>{t('tags.title')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.length === 0 && (
                      <tr>
                        <td colSpan={5} className="empty">{t('assets.noMatch')}</td>
                      </tr>
                    )}
                    {page.map((a) => {
                      const via = coveredBy(a.node_id);
                      const on = via !== undefined || pickedAssets.has(a.id);
                      return (
                        <tr key={a.id} className={on ? 'sel' : undefined}>
                          <td className="pick">
                            <input
                              type="checkbox"
                              aria-label={t('assign.pickAsset', { name: a.name })}
                              title={via ? t('assign.via', { path: paths.get(via) ?? '' }) : undefined}
                              checked={on}
                              disabled={via !== undefined}
                              onChange={(e) => { pickAssets([a], e.target.checked); }}
                            />
                          </td>
                          <td className="b">{a.name}</td>
                          <td className="d">{a.address}</td>
                          <td className="d">{a.node_id ? paths.get(a.node_id) : ''}</td>
                          <td><TagChips tags={a.tags} onPick={(tag) => { if (!tags.includes(tag)) { setTags([...tags, tag]); reset(); } }} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <div className="actions">
              <button type="button" className="btn" aria-label={t('assign.prev')} disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
              <button type="button" className="btn" aria-label={t('assign.next')} disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
              <span className="f">{t('assign.pageHint')}</span>
            </div>
          </div>
        </div>
        <div className="assign-foot">
          <div className="assign-sum" role="status">
            <b>{t('assign.picked', { nodes: pickedNodes.length, assets: pickedAssets.size })}</b>
            {total > 0 && (
              <>
                <button type="button" className="btn" aria-expanded={showPicked} onClick={() => { setShowPicked(!showPicked); }}>
                  {showPicked ? t('assign.hide') : t('assign.show')}
                </button>
                <button type="button" className="btn" onClick={() => { setPickedNodes([]); setPickedAssets(new Map()); }}>
                  {t('assign.clear')}
                </button>
              </>
            )}
            {(pickedNodes.length >= MAX_NODES || pickedAssets.size >= MAX_ASSETS) && <span className="hi">{t('assign.max', { nodes: MAX_NODES, assets: MAX_ASSETS })}</span>}
          </div>
          {showPicked && total > 0 && (
            <div className="picks assign-picks">
              {pickedNodes.map((id) => (
                <button key={id} type="button" className="tag pick" aria-label={t('policies.remove', { item: paths.get(id) ?? id })} onClick={() => { pickNode(id, false); }}>
                  ▸ {paths.get(id) ?? id} ×
                </button>
              ))}
              {[...pickedAssets].map(([id, name]) => (
                <button key={id} type="button" className="tag pick" aria-label={t('policies.remove', { item: name })} onClick={() => { pickAssets([{ id, name }], false); }}>
                  {name} ×
                </button>
              ))}
            </div>
          )}
          {apply.isError && <ErrorLine error={apply.error} />}
          {apply.isSuccess && (
            <p className="go" role="status">
              {t('acct.applied', { created: counts.created ?? 0, linked: counts.linked ?? 0, already: counts.already ?? 0 })}
              {(counts.conflict ?? 0) > 0 && <span className="hi"> {t('acct.conflicts', { n: counts.conflict ?? 0 })}</span>}
              {pushes.queued > 0 && <> {t('acct.pushed', { n: pushes.queued })}</>}
              {pushes.failed > 0 && (
                <span className="hi"> {t('acct.notPushed', { n: pushes.failed, reasons: pushes.reasons.map((r) => t(`acct.push.${r}`)).join(', ') })}</span>
              )}
            </p>
          )}
          <div className="actions">
            <button className="btn pri" type="submit" disabled={apply.isPending || template.status !== 'active' || total === 0}>
              {t('acct.applyButton', { n: total })}
            </button>
            <button className="btn" type="button" onClick={onClose}>
              {t('common.close')}
            </button>
            {template.status !== 'active' && <span className="f">{t('acct.disabledHint')}</span>}
          </div>
        </div>
      </form>
    </div>
  );
}
