// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { FilterEditor } from '../components/FilterEditor';
import { filterComplete, filterSummary, splitValues, type AttributeFilter } from '../lib/attrFilter';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useClipboardPolicies, useDeleteClipboardPolicy, useSaveClipboardPolicy, type ClipboardPolicy, type ClipboardPolicyInput } from '../lib/clipboardPolicies';
import { useT } from '../lib/i18n';
import { useLabels } from '../lib/policyLabels';
import { useSession } from '../lib/session';
import { AccountSelect, Picker } from './Policies';

/*
 * Clipboard policies (ADR-0160): who may copy text out of a remote desktop
 * or paste into one, and how much. For each operation, the first policy
 * that applies and names it decides; with none, the clipboard follows the
 * download and upload rights of the access, as before.
 */

type Labels = ReturnType<typeof useLabels>;
type Op = ClipboardPolicy['operations'][number];
const OPS: readonly Op[] = ['copy', 'paste'];
const MAX_CHARS = 262144;
const MAX_MB = 256;
const MB = 1 << 20;

/** A limit field: empty or 0 is the installation's. */
function limitValid(v: string, max: number): boolean {
  if (v.trim() === '') return true;
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 && n <= max;
}

function ClipboardPolicyEditor({ org, policy, labels, onDone }: { org: string; policy: ClipboardPolicy | undefined; labels: Labels; onDone: () => void }) {
  const t = useT();
  const save = useSaveClipboardPolicy(org);
  const del = useDeleteClipboardPolicy(org);
  const [name, setName] = useState(policy?.name ?? '');
  const [description, setDescription] = useState(policy?.description ?? '');
  const [priority, setPriority] = useState(String(policy?.priority ?? 100));
  const [active, setActive] = useState((policy?.status ?? 'active') === 'active');
  const [ops, setOps] = useState<Op[]>(policy?.operations ?? ['copy', 'paste']);
  const [action, setAction] = useState<ClipboardPolicy['action']>(policy?.action ?? 'allow');
  const shown = (n: number | undefined) => (n ? String(n) : '');
  const [copyChars, setCopyChars] = useState(shown(policy?.copy_max_chars));
  const [pasteChars, setPasteChars] = useState(shown(policy?.paste_max_chars));
  const [downMB, setDownMB] = useState(policy?.download_max_bytes ? String(Math.round(policy.download_max_bytes / MB)) : '');
  const [upMB, setUpMB] = useState(policy?.upload_max_bytes ? String(Math.round(policy.upload_max_bytes / MB)) : '');
  const [byUser, setByUser] = useState((policy?.user_filter.length ?? 0) > 0);
  const [userFilter, setUserFilter] = useState<AttributeFilter>(policy?.user_filter ?? []);
  const [users, setUsers] = useState<string[]>(policy?.subjects.users ?? []);
  const [groups, setGroups] = useState<string[]>(policy?.subjects.groups ?? []);
  const [byAsset, setByAsset] = useState((policy?.asset_filter.length ?? 0) > 0);
  const [assetFilter, setAssetFilter] = useState<AttributeFilter>(policy?.asset_filter ?? []);
  const [nodes, setNodes] = useState<string[]>(policy?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(policy?.targets.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(policy?.targets.accounts ?? []);
  const [pendingAccount, setPendingAccount] = useState<string | undefined>();
  const [accountNames, setAccountNames] = useState((policy?.account_names ?? []).join(', '));
  const [confirming, setConfirming] = useState(false);
  const busy = save.isPending || del.isPending;
  const prio = Number(priority);
  const allow = action === 'allow';
  const has = (o: Op) => ops.includes(o);
  const limitsValid =
    !allow ||
    ((!has('copy') || (limitValid(copyChars, MAX_CHARS) && limitValid(downMB, MAX_MB))) && (!has('paste') || (limitValid(pasteChars, MAX_CHARS) && limitValid(upMB, MAX_MB))));
  const filtersValid = (!byUser || (userFilter.length > 0 && filterComplete(userFilter))) && (!byAsset || (assetFilter.length > 0 && filterComplete(assetFilter)));
  const valid = name.trim() !== '' && ops.length > 0 && Number.isInteger(prio) && prio >= 1 && prio <= 1000 && limitsValid && filtersValid;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!valid) return;
    del.reset();
    const num = (v: string) => Number(v.trim() || '0');
    const body: ClipboardPolicyInput = {
      name: name.trim(),
      description,
      priority: prio,
      status: active ? 'active' : 'disabled',
      operations: OPS.filter(has),
      action,
      ...(allow && has('copy') ? { copy_max_chars: num(copyChars), download_max_bytes: num(downMB) * MB } : {}),
      ...(allow && has('paste') ? { paste_max_chars: num(pasteChars), upload_max_bytes: num(upMB) * MB } : {}),
      subjects: byUser ? { users: [], groups: [] } : { users, groups },
      user_filter: byUser ? userFilter : [],
      targets: byAsset ? { nodes: [], assets: [], accounts: [] } : { nodes, assets, accounts },
      asset_filter: byAsset ? assetFilter : [],
      account_names: splitValues(accountNames),
    };
    save.mutate({ ...(policy ? { id: policy.id } : {}), body }, { onSuccess: onDone });
  };
  const destroy = () => {
    if (!policy) return;
    save.reset();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    del.mutate(policy.id, { onSuccess: onDone });
  };
  const title = policy ? t('ppol.editTitle', { name: policy.name }) : t('ppol.new');
  const limit = (id: string, label: string, value: string, set: (v: string) => void, max: number, unit: string) => (
    <>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <span>
        <input id={id} className="box num" type="number" min={0} max={max} placeholder={t('ppol.installation')} value={value} onChange={(e) => { set(e.target.value); }} />
        <span className="f"> {unit}</span>
      </span>
    </>
  );

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
        {policy && <span className="d"> · v{policy.version}</span>}
      </div>
      <label htmlFor="ppol-name" className="d">
        {t('policies.name')}
      </label>
      <input id="ppol-name" className="box" required maxLength={128} autoFocus spellCheck={false} value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="ppol-desc" className="d">
        {t('policies.description')}
      </label>
      <input id="ppol-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <label htmlFor="ppol-prio" className="d">
        {t('cpol.priority')}
      </label>
      <input id="ppol-prio" className="box hm" type="number" min={1} max={1000} required value={priority} onChange={(e) => { setPriority(e.target.value); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('policies.active')}
      </label>

      <div className="full sec">
        <b>{t('ppol.decides')}</b>
      </div>
      <span className="d">{t('ppol.operations')}</span>
      <span className="picks">
        {OPS.map((o) => (
          <label key={o} className="check">
            <input type="checkbox" checked={has(o)} onChange={(e) => { setOps((cur) => (e.target.checked ? OPS.filter((x) => x === o || cur.includes(x)) : cur.filter((x) => x !== o))); }} />
            {t(`ppol.op.${o}`)}
          </label>
        ))}
      </span>
      <span className="d">{t('ppol.action')}</span>
      <span className="tabs" role="radiogroup" aria-label={t('ppol.action')}>
        {(['allow', 'deny'] as const).map((a) => (
          <button key={a} type="button" role="radio" aria-checked={action === a} className={`tab${action === a ? ' on' : ''}`} onClick={() => { setAction(a); }}>
            {t(`ppol.action.${a}`)}
          </button>
        ))}
      </span>
      {allow && has('copy') && limit('ppol-copy', t('ppol.copyChars'), copyChars, setCopyChars, MAX_CHARS, t('ppol.chars'))}
      {allow && has('paste') && limit('ppol-paste', t('ppol.pasteChars'), pasteChars, setPasteChars, MAX_CHARS, t('ppol.chars'))}
      {allow && has('copy') && limit('ppol-down', t('ppol.downFile'), downMB, setDownMB, MAX_MB, t('ppol.mb'))}
      {allow && has('paste') && limit('ppol-up', t('ppol.upFile'), upMB, setUpMB, MAX_MB, t('ppol.mb'))}
      {!limitsValid && <p className="full f bad">{t('ppol.limitsInvalid')}</p>}

      <div className="full sec">
        <b>{t('policies.who')}</b> <span className="f">{t('cpol.whoNote')}</span>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={byUser} onChange={(e) => { setByUser(e.target.checked); }} />
        {t('who.byFilter')}
      </label>
      {byUser ? (
        <div className="full">
          <FilterEditor id="ppol-user-filter" kind="user" value={userFilter} onChange={setUserFilter} />
        </div>
      ) : (
        <>
          <Picker id="ppol-users" label={t('policies.users')} options={labels.users} value={users} onChange={setUsers} labelOf={labels.label} />
          <Picker id="ppol-groups" label={t('policies.groups')} options={labels.groups} value={groups} onChange={setGroups} labelOf={labels.label} />
        </>
      )}

      <div className="full sec">
        <b>{t('policies.what')}</b> <span className="f">{t('ppol.whatNote')}</span>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={byAsset} onChange={(e) => { setByAsset(e.target.checked); }} />
        {t('what.byFilter')}
      </label>
      {byAsset ? (
        <div className="full">
          <FilterEditor id="ppol-asset-filter" kind="asset" value={assetFilter} onChange={setAssetFilter} />
        </div>
      ) : (
        <>
          <Picker id="ppol-nodes" label={t('policies.nodes')} options={labels.nodes} value={nodes} onChange={setNodes} labelOf={labels.label} />
          <Picker id="ppol-assets" label={t('policies.assets')} options={labels.assets} value={assets} onChange={setAssets} labelOf={labels.label} />
          <span className="d">{t('policies.accounts')}</span>
          <div className="picks">
            {accounts.map((v) => (
              <button key={v} type="button" className="tag pick" aria-label={t('policies.remove', { item: labels.label(v) })} onClick={() => { setAccounts((a) => a.filter((x) => x !== v)); }}>
                {labels.label(v)} ×
              </button>
            ))}
          </div>
          <AccountSelect org={org} idPrefix="ppol-acc" assets={labels.assets} onPick={(a) => { setPendingAccount(a?.id); }} pickLabel={t('policies.accountOn')} />
          <span />
          <span>
            <button
              className="btn"
              type="button"
              disabled={!pendingAccount || accounts.includes(pendingAccount) || accounts.length >= 100}
              onClick={() => {
                if (pendingAccount) setAccounts((a) => [...a, pendingAccount]);
              }}
            >
              + {t('policies.addAccount')}
            </button>
          </span>
        </>
      )}
      <label htmlFor="ppol-names" className="d">
        {t('pol.accountNames')}
      </label>
      <input id="ppol-names" className="box" maxLength={2000} spellCheck={false} placeholder="Administrator" value={accountNames} onChange={(e) => { setAccountNames(e.target.value); }} />

      {save.isError && (
        <div className="full">
          <ErrorLine error={save.error} />
        </div>
      )}
      {del.isError && (
        <div className="full">
          <ErrorLine error={del.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy || !valid}>
          {policy ? t('policies.save') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        {policy && (
          <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
            {confirming ? t('policies.deleteConfirm') : t('policies.delete')}
          </button>
        )}
      </div>
    </form>
  );
}

/** The limits of an allow in a few words: "texte 500 car. · fichier 10 Mo". */
function limitsLabel(t: ReturnType<typeof useT>, p: ClipboardPolicy): string {
  if (p.action === 'deny') return '';
  const parts: string[] = [];
  const chars = Math.max(p.operations.includes('copy') ? p.copy_max_chars : 0, p.operations.includes('paste') ? p.paste_max_chars : 0);
  const bytes = Math.max(p.operations.includes('copy') ? p.download_max_bytes : 0, p.operations.includes('paste') ? p.upload_max_bytes : 0);
  if (chars) parts.push(t('ppol.sumChars', { n: chars }));
  if (bytes) parts.push(t('ppol.sumMB', { n: Math.round(bytes / MB) }));
  return parts.join(' · ');
}

export function ClipboardPoliciesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const canWrite = permissions.has('policies:write') || permissions.has('installation:organizations:write');
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const [q, setQ] = useState('');
  const policies = useClipboardPolicies(orgId, q.trim());
  const items = useMemo(() => policies.data?.items ?? [], [policies.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((p) => p.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  const [editing, setEditing] = useState<string | null>(null);
  const editingPolicy = editing && editing !== 'new' ? items.find((p) => p.id === editing) : undefined;
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);
  const [info, setInfo] = useState(false);

  return (
    <>
      <div className="head">
        <h1>{t('ppol.title')}</h1>
        <button type="button" className="b link d" aria-expanded={info} aria-label={t('ppol.info')} onClick={() => { setInfo((v) => !v); }}>
          ⓘ
        </button>
        {canWrite && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('ppol.new')}
            </button>
          </span>
        )}
      </div>
      {info && <p className="pad f">{t('ppol.help')}</p>}
      {editing !== null && (editing === 'new' || editingPolicy) && (
        <div className="pn">
          <ClipboardPolicyEditor key={editing} org={orgId} policy={editingPolicy} labels={labels} onDone={() => { setEditing(null); }} />
        </div>
      )}
      <div className="pad">
        <input className="box" type="search" aria-label={t('ppol.search')} placeholder={t('ppol.search')} maxLength={200} value={q} onChange={(e) => { setQ(e.target.value); }} />
      </div>
      {policies.isError && <ErrorLine error={policies.error} />}
      {policies.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th className="num">{t('cpol.priority')}</th>
                <th>{t('policies.name')}</th>
                <th>{t('ppol.decides')}</th>
                <th>{t('policies.who')}</th>
                <th>{t('policies.what')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {q.trim() ? t('cpol.noMatch') : t('ppol.none')}
                  </td>
                </tr>
              )}
              {items.map((p) => (
                <tr key={p.id} className={`row${editing === p.id ? ' sel' : ''}`} {...(canWrite ? { onClick: () => { setEditing(p.id); } } : {})}>
                  <td>
                    <StatusLabel status={p.status} />
                  </td>
                  <td className="num">{p.priority}</td>
                  <td>
                    {canWrite ? (
                      <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setEditing(p.id); }}>
                        {p.name}
                      </button>
                    ) : (
                      <b>{p.name}</b>
                    )}
                    {p.description && <div className="f">{p.description}</div>}
                  </td>
                  <td>
                    <span className={`st ${p.action === 'allow' ? 'st-go' : 'st-red'}`}>{t(`ppol.action.${p.action}`)}</span>{' '}
                    {p.operations.map((o) => t(`ppol.op.${o}`)).join(', ')}
                    {limitsLabel(t, p) && <div className="f">{limitsLabel(t, p)}</div>}
                  </td>
                  <td>
                    {(p.user_filter.length > 0 ? filterSummary(p.user_filter, t) : [...list(p.subjects.users), ...list(p.subjects.groups).map((g) => `@${g}`)].join(', ')) || (
                      <span className="f">{t(p.everyone ? 'cpol.everyone' : 'cpol.nobody')}</span>
                    )}
                  </td>
                  <td className="tag">
                    {[
                      ...(p.asset_filter.length > 0 ? [filterSummary(p.asset_filter, t)] : [...list(p.targets.nodes).map((n) => `${n}/`), ...list(p.targets.assets), ...list(p.targets.accounts)]),
                      ...(p.account_names.length > 0 ? [t('pol.sumAccounts', { names: p.account_names.join(', ') })] : []),
                    ].join(', ') || <span className="f">{t('ppol.everywhere')}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {policies.data?.next_cursor && <p className="f pad">{t('cpol.more')}</p>}
        </div>
      )}
    </>
  );
}
