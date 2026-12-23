// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Fragment, useMemo, useState, type SyntheticEvent } from 'react';
import { FilterEditor } from '../components/FilterEditor';
import { filterComplete, filterSummary, splitValues, type AttributeFilter } from '../lib/attrFilter';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import {
  MASKING_METHODS,
  MASKING_PROTOCOLS,
  maskPreview,
  splitColumns,
  useDeleteMaskingPolicy,
  useMaskingPolicies,
  useSaveMaskingPolicy,
  type MaskingMethod,
  type MaskingPolicy,
  type MaskingPolicyInput,
  type MaskingProtocol,
} from '../lib/maskingPolicies';
import { AccountSelect, Picker } from './Policies';
import { useLabels } from '../lib/policyLabels';

type Labels = ReturnType<typeof useLabels>;

const SAMPLES: Record<MaskingMethod, string> = {
  partial: '4111 1111 1111 1111',
  email: 'jeanne.dupont@example.com',
  redact: '+41 79 123 45 67',
  hash: 'CH93 0076 2011 6238 5295 7',
};

/** Creates or replaces a masking policy; the server checks everything again. */
function MaskingPolicyEditor({ org, policy, labels, onDone }: { org: string; policy: MaskingPolicy | undefined; labels: Labels; onDone: () => void }) {
  const t = useT();
  const save = useSaveMaskingPolicy(org);
  const del = useDeleteMaskingPolicy(org);
  const [name, setName] = useState(policy?.name ?? '');
  const [description, setDescription] = useState(policy?.description ?? '');
  const [priority, setPriority] = useState(String(policy?.priority ?? 100));
  const [active, setActive] = useState((policy?.status ?? 'active') === 'active');
  const [columns, setColumns] = useState((policy?.columns ?? []).join('\n'));
  const [method, setMethod] = useState<MaskingMethod>(policy?.method ?? 'partial');
  const [keepStart, setKeepStart] = useState(String(policy?.keep_start ?? 0));
  const [keepEnd, setKeepEnd] = useState(String(policy?.method === 'partial' ? policy.keep_end : 4));
  const [sample, setSample] = useState('');
  const [protocols, setProtocols] = useState<string[]>(policy?.protocols ?? []);
  const [users, setUsers] = useState<string[]>(policy?.subjects.users ?? []);
  const [groups, setGroups] = useState<string[]>(policy?.subjects.groups ?? []);
  const [nodes, setNodes] = useState<string[]>(policy?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(policy?.targets.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(policy?.targets.accounts ?? []);
  const [pendingAccount, setPendingAccount] = useState<string | undefined>();
  const [maskText, setMaskText] = useState(policy?.mask_text ?? '******');
  const [byUser, setByUser] = useState((policy?.user_filter.length ?? 0) > 0);
  const [userFilter, setUserFilter] = useState<AttributeFilter>(policy?.user_filter ?? []);
  const [byAsset, setByAsset] = useState((policy?.asset_filter.length ?? 0) > 0);
  const [assetFilter, setAssetFilter] = useState<AttributeFilter>(policy?.asset_filter ?? []);
  const [accountNames, setAccountNames] = useState((policy?.account_names ?? []).join(', '));
  const [confirming, setConfirming] = useState(false);
  const busy = save.isPending || del.isPending;
  const list = splitColumns(columns);
  const prio = Number(priority);
  const partial = method === 'partial';
  const ks = Number(keepStart);
  const ke = Number(keepEnd);
  const keepValid = !partial || (Number.isInteger(ks) && Number.isInteger(ke) && ks >= 0 && ke >= 0 && ks <= 16 && ke <= 16 && ks + ke > 0);
  const onlyWildcards = list.some((c) => c.replace(/[*?]/g, '') === '');
  // Any printable text of 1 to 32 characters, as the gateway accepts it.
  // eslint-disable-next-line no-control-regex
  const textValid = /^[^\u0000-\u001f\u007f]{1,32}$/u.test(maskText);
  const filtersValid = (!byUser || (userFilter.length > 0 && filterComplete(userFilter))) && (!byAsset || (assetFilter.length > 0 && filterComplete(assetFilter)));
  const valid =
    list.length > 0 && list.length <= 50 && !onlyWildcards && Number.isInteger(prio) && prio >= 1 && prio <= 1000 && keepValid && textValid && filtersValid;
  const shownSample = sample || SAMPLES[method];

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!valid) return;
    del.reset();
    const body: MaskingPolicyInput = {
      name: name.trim(),
      description,
      priority: prio,
      status: active ? 'active' : 'disabled',
      columns: list,
      method,
      ...(partial ? { keep_start: ks, keep_end: ke } : {}),
      ...(method !== 'hash' ? { mask_text: maskText } : {}),
      protocols: protocols as MaskingProtocol[],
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
  const toggleProtocol = (p: string) => {
    setProtocols((cur) => (cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p]));
  };
  const title = policy ? t('mpol.editTitle', { name: policy.name }) : t('mpol.new');

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
        {policy && <span className="d"> · v{policy.version}</span>}
      </div>
      <label htmlFor="mpol-name" className="d">
        {t('policies.name')}
      </label>
      <input id="mpol-name" className="box" required maxLength={128} autoFocus spellCheck={false} value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="mpol-desc" className="d">
        {t('policies.description')}
      </label>
      <input id="mpol-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <label htmlFor="mpol-prio" className="d">
        {t('cpol.priority')}
      </label>
      <span>
        <input id="mpol-prio" className="box hm" type="number" min={1} max={1000} required value={priority} onChange={(e) => { setPriority(e.target.value); }} />
        <span className="f"> {t('mpol.priorityHint')}</span>
      </span>
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('policies.active')}
      </label>

      <div className="full sec">
        <b>{t('mpol.columnsTitle')}</b>
      </div>
      <label htmlFor="mpol-columns" className="d">
        {t('mpol.columns')}
      </label>
      <textarea
        id="mpol-columns"
        className="box mono"
        rows={3}
        required
        spellCheck={false}
        placeholder={'card_number\n*iban*\nphone*'}
        value={columns}
        onChange={(e) => { setColumns(e.target.value); }}
      />
      <p className="full f">{t('mpol.columnsNote')}</p>
      {onlyWildcards && <p className="full f bad">{t('mpol.onlyWildcards')}</p>}

      <span className="d">{t('mpol.method')}</span>
      <span className="tabs" role="radiogroup" aria-label={t('mpol.method')}>
        {MASKING_METHODS.map((v) => (
          <button key={v} type="button" role="radio" aria-checked={method === v} className={`tab${method === v ? ' on' : ''}`} onClick={() => { setMethod(v); }}>
            {t(`mpol.method.${v}`)}
          </button>
        ))}
      </span>
      <p className="full f">{t(`mpol.methodNote.${method}`)}</p>
      {partial && (
        <>
          <label htmlFor="mpol-ks" className="d">
            {t('mpol.keep')}
          </label>
          <span>
            <input id="mpol-ks" className="box hm" type="number" min={0} max={16} aria-label={t('mpol.keepStart')} value={keepStart} onChange={(e) => { setKeepStart(e.target.value); }} />
            <span className="f"> {t('mpol.keepStart')} · </span>
            <input id="mpol-ke" className="box hm" type="number" min={0} max={16} aria-label={t('mpol.keepEnd')} value={keepEnd} onChange={(e) => { setKeepEnd(e.target.value); }} />
            <span className="f"> {t('mpol.keepEnd')}</span>
          </span>
          {!keepValid && <p className="full f bad">{t('mpol.keepInvalid')}</p>}
        </>
      )}
      {method !== 'hash' && (
        <>
          <label htmlFor="mpol-text" className="d">
            {t('mpol.maskText')}
          </label>
          <input id="mpol-text" className="box mono hm" maxLength={32} spellCheck={false} value={maskText} onChange={(e) => { setMaskText(e.target.value); }} />
        </>
      )}
      <label htmlFor="mpol-sample" className="d">
        {t('mpol.preview')}
      </label>
      <span>
        <input id="mpol-sample" className="box mono" spellCheck={false} placeholder={SAMPLES[method]} value={sample} onChange={(e) => { setSample(e.target.value); }} />
        <span className="f"> → </span>
        <code aria-live="polite">{keepValid ? maskPreview(method, shownSample, ks, ke, maskText) : '…'}</code>
      </span>

      <span className="d">{t('policies.protocols')}</span>
      <span className="picks">
        {MASKING_PROTOCOLS.map((p) => (
          <label key={p} className="check">
            <input type="checkbox" checked={protocols.includes(p)} onChange={() => { toggleProtocol(p); }} />
            {t(`mpol.protocol.${p}`)}
          </label>
        ))}
        <span className="f">{t('mpol.protocolsNote')}</span>
      </span>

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
          <FilterEditor id="mpol-user-filter" kind="user" value={userFilter} onChange={setUserFilter} />
        </div>
      ) : (
        <>
          <Picker id="mpol-users" label={t('policies.users')} options={labels.users} value={users} onChange={setUsers} labelOf={labels.label} />
          <Picker id="mpol-groups" label={t('policies.groups')} options={labels.groups} value={groups} onChange={setGroups} labelOf={labels.label} />
        </>
      )}

      <div className="full sec">
        <b>{t('policies.what')}</b> <span className="f">{t('mpol.whatNote')}</span>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={byAsset} onChange={(e) => { setByAsset(e.target.checked); }} />
        {t('what.byFilter')}
      </label>
      {byAsset ? (
        <div className="full">
          <FilterEditor id="mpol-asset-filter" kind="asset" value={assetFilter} onChange={setAssetFilter} />
        </div>
      ) : (
        <>
      <Picker id="mpol-nodes" label={t('policies.nodes')} options={labels.nodes} value={nodes} onChange={setNodes} labelOf={labels.label} />
      <Picker id="mpol-assets" label={t('policies.assets')} options={labels.assets} value={assets} onChange={setAssets} labelOf={labels.label} />
      <span className="d">{t('policies.accounts')}</span>
      <div className="picks">
        {accounts.map((v) => (
          <button
            key={v}
            type="button"
            className="tag pick"
            aria-label={t('policies.remove', { item: labels.label(v) })}
            onClick={() => { setAccounts((a) => a.filter((x) => x !== v)); }}
          >
            {labels.label(v)} ×
          </button>
        ))}
      </div>
      <AccountSelect org={org} idPrefix="mpol-acc" assets={labels.assets} onPick={(a) => { setPendingAccount(a?.id); }} pickLabel={t('policies.accountOn')} />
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
      <label htmlFor="mpol-names" className="d">
        {t('pol.accountNames')}
      </label>
      <input id="mpol-names" className="box" maxLength={2000} spellCheck={false} placeholder="postgres, sa" value={accountNames} onChange={(e) => { setAccountNames(e.target.value); }} />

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

/** How a policy masks, in a few words: "4 derniers gardés", "e-mail"… */
function methodLabel(t: ReturnType<typeof useT>, p: MaskingPolicy): string {
  if (p.method !== 'partial') return t(`mpol.method.${p.method}`);
  return t('mpol.keeps', { start: p.keep_start, end: p.keep_end });
}

export function MaskingPoliciesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const install = permissions.has('installation:organizations:write');
  const canWrite = permissions.has('policies:write') || install;
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const [q, setQ] = useState('');
  const policies = useMaskingPolicies(orgId, q.trim());
  const items = useMemo(() => policies.data?.items ?? [], [policies.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((p) => p.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  const [editing, setEditing] = useState<string | null>(null);
  const editingPolicy = editing && editing !== 'new' ? items.find((p) => p.id === editing) : undefined;
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);
  const active = items.filter((p) => p.status === 'active').length;

  return (
    <>
      <div className="head">
        <h1>{t('mpol.title')}</h1>
        <span className="d">{t('mpol.subtitle', { n: active })}</span>
        {canWrite && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('mpol.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{t('mpol.rule')}</p>
      </div>
      {editing !== null && (editing === 'new' || editingPolicy) && (
        <div className="pn">
          <MaskingPolicyEditor key={editing} org={orgId} policy={editingPolicy} labels={labels} onDone={() => { setEditing(null); }} />
        </div>
      )}
      <div className="pad">
        <input className="box" type="search" aria-label={t('mpol.search')} placeholder={t('mpol.search')} maxLength={200} value={q} onChange={(e) => { setQ(e.target.value); }} />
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
                <th>{t('mpol.columns')}</th>
                <th>{t('mpol.method')}</th>
                <th>{t('policies.who')}</th>
                <th>{t('policies.what')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    {q.trim() ? t('cpol.noMatch') : t('mpol.none')}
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
                  <td className="cmd">
                    {p.columns.slice(0, 4).map((x, i) => (
                      <Fragment key={x}>
                        {i > 0 && ' '}
                        <code>{x}</code>
                      </Fragment>
                    ))}
                    {p.columns.length > 4 && <span className="d"> +{p.columns.length - 4}</span>}
                    {p.protocols.length > 0 && <div className="f">{p.protocols.join(' ')}</div>}
                  </td>
                  <td>{methodLabel(t, p)}</td>
                  <td>
                    {(p.user_filter.length > 0 ? filterSummary(p.user_filter, t) : [...list(p.subjects.users), ...list(p.subjects.groups).map((g) => `@${g}`)].join(', ')) || (
                      <span className="f">{t(p.everyone ? 'cpol.everyone' : 'cpol.nobody')}</span>
                    )}
                  </td>
                  <td className="tag">
                    {[
                      ...(p.asset_filter.length > 0 ? [filterSummary(p.asset_filter, t)] : [...list(p.targets.nodes).map((n) => `${n}/`), ...list(p.targets.assets), ...list(p.targets.accounts)]),
                      ...(p.account_names.length > 0 ? [t('pol.sumAccounts', { names: p.account_names.join(', ') })] : []),
                    ].join(', ') || (
                      <span className="f">{t('mpol.everywhere')}</span>
                    )}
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
