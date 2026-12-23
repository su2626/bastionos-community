// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Info } from '../components/Info';
import { useMemo, useState, type ReactNode, type SyntheticEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { AssetIcon } from '../components/AssetIcon';
import { FilterEditor } from '../components/FilterEditor';
import { filterComplete, filterSummary, splitValues, type AttributeFilter } from '../lib/attrFilter';
import { GroupCombo } from '../components/GroupCombo';
import { MemberCombo } from '../components/MemberCombo';
import { NodeTree } from '../components/NodeTree';
import { ErrorLine, Loading } from '../components/ui';
import { WeekGrid } from '../components/WeekGrid';
import { useDebounced } from '../lib/debounce';
import { useT } from '../lib/i18n';
import { useAssets, useOrgAccounts } from '../lib/inventory';
import type { Key } from '../lib/messages';
import {
  ACTIONS,
  dayRuns,
  defaultActions,
  fromLocalInput,
  splitAddresses,
  toLocalInput,
  useDeletePolicy,
  usePolicies,
  useSavePolicy,
  type AccessPolicy,
  type AccessPolicyInput,
  type PolicyAction,
  type ScheduleWindow,
  type Weekday,
} from '../lib/policies';
import { useLabels } from '../lib/policyLabels';
import { useSession } from '../lib/session';

/*
 * One access policy, on a page of its own (ADR-0024): who, on what, which
 * rights, and the conditions, in that order, with the policy written out
 * in words beside it. Every picker searches the server, so that hundreds
 * of members, groups, folders, assets and accounts never load at once.
 */

/** The protocols a policy may name, as the gateways speak them. */
const POLICY_PROTOCOLS = ['ssh', 'telnet', 'rdp', 'vnc', 'web', 'postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'] as const;

const PROTOCOL_NAMES: Record<string, string> = {
  ssh: 'SSH / SFTP',
  telnet: 'Telnet',
  rdp: 'RDP',
  vnc: 'VNC',
  web: 'Web',
  postgresql: 'PostgreSQL',
  mysql: 'MySQL / MariaDB',
  redis: 'Redis',
  mongodb: 'MongoDB',
  sqlserver: 'SQL Server',
  oracle: 'Oracle',
  kubernetes: 'Kubernetes',
};

/** How a policy names its users, or its targets (ADR-0160). */
type Scope = 'named' | 'all' | 'filter';

function timeZones(): string[] {
  try {
    return Intl.supportedValuesOf('timeZone');
  } catch {
    return [];
  }
}

function Step({ n, title, hint, children }: { n: number; title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="pol-step" aria-label={title}>
      <header>
        <span className="pol-n">{n}</span>
        <h2>{title}</h2>
        {hint && <Info text={hint} />}
      </header>
      <div className="pol-body">{children}</div>
    </section>
  );
}

/** Chosen items, each removable. */
function Chips({ ids, label, onRemove, prefix = '' }: { ids: readonly string[]; label: (id: string) => string; onRemove: (id: string) => void; prefix?: string }) {
  const t = useT();
  if (ids.length === 0) return null;
  return (
    <div className="picks">
      {ids.map((id) => (
        <button key={id} type="button" className="tag pick" aria-label={t('policies.remove', { item: label(id) })} onClick={() => { onRemove(id); }}>
          {prefix}
          {label(id)} ×
        </button>
      ))}
    </div>
  );
}

/** Assets found on the server as one types, each with a box that picks it. */
function AssetSearch({ org, picked, onPick }: { org: string; picked: readonly string[]; onPick: (id: string, name: string, on: boolean) => void }) {
  const t = useT();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useAssets(org, { q, status: 'active' }, 30);
  return (
    <div className="pol-search">
      <input className="box" type="search" value={text} maxLength={200} placeholder={t('pol.findAsset')} aria-label={t('pol.findAsset')} onChange={(e) => { setText(e.target.value); }} />
      <ul className="pol-results" aria-label={t('policies.assets')}>
        {(found.data?.items ?? []).map((a) => (
          <li key={a.id}>
            <label className="check">
              <input type="checkbox" checked={picked.includes(a.id)} onChange={(e) => { onPick(a.id, a.name, e.target.checked); }} />
              <AssetIcon platform={a.platform} size={16} />
              <b>{a.name}</b> <span className="f">{a.address}</span>
            </label>
          </li>
        ))}
        {found.data?.items.length === 0 && <li className="f">{t('assets.noMatch')}</li>}
      </ul>
      {found.data?.next_cursor && <p className="f">{t('pol.more')}</p>}
    </div>
  );
}

/** Accounts found on the server as one types (username or asset), each with a box. */
function AccountSearch({ org, picked, onPick }: { org: string; picked: readonly string[]; onPick: (id: string, name: string, on: boolean) => void }) {
  const t = useT();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useOrgAccounts(org, q ? { q } : {});
  return (
    <div className="pol-search">
      <input className="box" type="search" value={text} maxLength={200} placeholder={t('pol.findAccount')} aria-label={t('pol.findAccount')} onChange={(e) => { setText(e.target.value); }} />
      <ul className="pol-results" aria-label={t('policies.accounts')}>
        {(found.data?.items ?? []).map((c) => (
          <li key={c.id}>
            <label className="check">
              <input type="checkbox" checked={picked.includes(c.id)} onChange={(e) => { onPick(c.id, `${c.username}@${c.asset_name}`, e.target.checked); }} />
              <b>{c.username}</b>
              <span className="f">@{c.asset_name}</span>
            </label>
          </li>
        ))}
        {found.data?.items.length === 0 && <li className="f">{t('assets.noMatch')}</li>}
      </ul>
      {found.data?.next_cursor && <p className="f">{t('pol.more')}</p>}
    </div>
  );
}

type TargetTab = 'nodes' | 'assets' | 'accounts';

function ScopeTabs({ label, value, onChange, names }: { label: string; value: Scope; onChange: (s: Scope) => void; names: Record<Scope, string> }) {
  return (
    <div className="tabs pol-scope" role="radiogroup" aria-label={label}>
      {(['named', 'all', 'filter'] as const).map((k) => (
        <button key={k} type="button" role="radio" aria-checked={value === k} className={`tab${value === k ? ' on' : ''}`} onClick={() => { onChange(k); }}>
          {names[k]}
        </button>
      ))}
    </div>
  );
}

interface Preset {
  name: string;
  users: string[];
  assets: string[];
}

function Editor({ org, policy, preset }: { org: string; policy: AccessPolicy | undefined; preset: Preset | undefined }) {
  const t = useT();
  const navigate = useNavigate();
  const { permissions } = useSession();
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const save = useSavePolicy(org);
  const del = useDeletePolicy(org);
  const [name, setName] = useState(policy?.name ?? preset?.name ?? '');
  const [description, setDescription] = useState(policy?.description ?? '');
  const [effect, setEffect] = useState<AccessPolicy['effect']>(policy?.effect ?? 'allow');
  const [active, setActive] = useState((policy?.status ?? 'active') === 'active');
  const [actions, setActions] = useState<PolicyAction[]>(policy?.actions ?? defaultActions('allow'));
  const [actionsTouched, setActionsTouched] = useState(policy !== undefined);
  const [priority, setPriority] = useState(String(policy?.priority ?? 50));
  const [whoScope, setWhoScope] = useState<Scope>(policy?.all_users ? 'all' : policy?.user_filter.length ? 'filter' : 'named');
  const [userFilter, setUserFilter] = useState<AttributeFilter>(policy?.user_filter ?? []);
  const [whatScope, setWhatScope] = useState<Scope>(policy?.all_assets ? 'all' : policy?.asset_filter.length ? 'filter' : 'named');
  const [assetFilter, setAssetFilter] = useState<AttributeFilter>(policy?.asset_filter ?? []);
  const [accountNames, setAccountNames] = useState((policy?.account_names ?? []).join(', '));
  const [users, setUsers] = useState<string[]>(policy?.subjects.users ?? preset?.users ?? []);
  const [groups, setGroups] = useState<string[]>(policy?.subjects.groups ?? []);
  const [nodes, setNodes] = useState<string[]>(policy?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(policy?.targets.assets ?? preset?.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(policy?.targets.accounts ?? []);
  const [protocols, setProtocols] = useState<string[]>(policy?.protocols ?? []);
  // Protocols stored outside the list (the API takes any name) stay chips of
  // their own, so that saving never widens a policy by dropping them.
  const chips = useMemo(() => [...POLICY_PROTOCOLS, ...(policy?.protocols ?? []).filter((p) => !(POLICY_PROTOCOLS as readonly string[]).includes(p))], [policy]);
  const [cidrs, setCidrs] = useState([...(policy?.source_cidrs ?? []), ...(policy?.source_ranges ?? [])].join('\n'));
  const [from, setFrom] = useState(toLocalInput(policy?.valid_from));
  const [until, setUntil] = useState(toLocalInput(policy?.valid_until));
  const [zone, setZone] = useState(policy?.time_zone ?? 'UTC');
  const [schedule, setSchedule] = useState<ScheduleWindow[]>(policy?.schedule ?? []);
  const [tab, setTab] = useState<TargetTab>(policy?.targets.accounts?.length ? 'accounts' : policy?.targets.nodes?.length ? 'nodes' : 'assets');
  const [confirming, setConfirming] = useState(false);
  // A reviewer confirms each connection of an allow (ADR-0138).
  const [confirmOn, setConfirmOn] = useState(policy?.confirmation !== undefined);
  const [confirmUsers, setConfirmUsers] = useState<string[]>(policy?.confirmation?.users ?? []);
  const [confirmGroups, setConfirmGroups] = useState<string[]>(policy?.confirmation?.groups ?? []);
  const [confirmMinutes, setConfirmMinutes] = useState(String(policy?.confirmation?.minutes ?? 5));
  // Names of what was picked here, for the chips and the summary.
  const [names, setNames] = useState<Map<string, string>>(new Map());
  const known = useMemo(() => [...(policy?.targets.accounts ?? [])], [policy]);
  const labels = useLabels(org, known, canMembers, canGroups);
  const label = (id: string) => names.get(id) ?? labels.label(id);
  const named = (id: string, n: string) => {
    setNames((m) => new Map(m).set(id, n));
  };
  const toggle = (set: (f: (v: string[]) => string[]) => void) => (id: string, n: string, on: boolean) => {
    named(id, n);
    set((v) => (on ? (v.includes(id) ? v : [...v, id].slice(0, 100)) : v.filter((x) => x !== id)));
  };
  const zones = useMemo(() => timeZones(), []);
  const conditions = cidrs.trim() !== '' || from !== '' || until !== '' || schedule.length > 0;
  const [showConditions, setShowConditions] = useState(conditions);
  const busy = save.isPending || del.isPending;
  const dayName = (d: Weekday) => t(`day.${d}` as Key);
  const done = () => { void navigate('/admin/policies'); };

  const addresses = splitAddresses(cidrs);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (actions.length === 0) return;
    del.reset();
    const validFrom = from === toLocalInput(policy?.valid_from) ? policy?.valid_from : fromLocalInput(from);
    const validUntil = until === toLocalInput(policy?.valid_until) ? policy?.valid_until : fromLocalInput(until);
    const body: AccessPolicyInput = {
      name: name.trim(),
      description,
      effect,
      actions: ACTIONS.filter((a) => actions.includes(a)),
      status: active ? 'active' : 'disabled',
      priority: Number(priority),
      subjects: whoScope === 'named' ? { users, groups } : { users: [], groups: [] },
      all_users: whoScope === 'all',
      user_filter: whoScope === 'filter' ? userFilter : [],
      targets: whatScope === 'named' ? { nodes, assets, accounts } : { nodes: [], assets: [], accounts: [] },
      all_assets: whatScope === 'all',
      asset_filter: whatScope === 'filter' ? assetFilter : [],
      account_names: splitValues(accountNames),
      protocols: chips.filter((p) => protocols.includes(p)),
      source_cidrs: addresses.cidrs,
      source_ranges: addresses.ranges,
      time_zone: zone.trim() || 'UTC',
      schedule,
      ...(effect === 'allow' && confirmOn && confirmUsers.length + confirmGroups.length > 0
        ? { confirmation: { users: confirmUsers, groups: confirmGroups, minutes: Number(confirmMinutes) } }
        : {}),
      ...(validFrom ? { valid_from: validFrom } : {}),
      ...(validUntil ? { valid_until: validUntil } : {}),
    };
    save.mutate({ ...(policy ? { id: policy.id } : {}), body }, { onSuccess: done });
  };
  const destroy = () => {
    if (!policy) return;
    save.reset();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    del.mutate(policy.id, { onSuccess: done });
  };
  const title = policy ? t('policies.editTitle', { name: policy.name }) : t('policies.new');

  // Granted by a premium module (ADR-0075): never edited, deleting revokes it.
  if (policy?.managed_by) {
    return (
      <section aria-label={title} className="pol-page">
        <div className="pol-main">
          <p className="callout">{t('policies.managedNotice', { until: policy.valid_until ? new Date(policy.valid_until).toLocaleString() : '' })}</p>
          {del.isError && <ErrorLine error={del.error} />}
          <div className="actions">
            <button className="btn" type="button" onClick={done}>
              {t('common.cancel')}
            </button>
            <button className="btn kill" type="button" disabled={del.isPending} onClick={destroy}>
              {confirming ? t('policies.revokeConfirm') : t('policies.revoke')}
            </button>
          </div>
        </div>
      </section>
    );
  }

  // The policy in words, as it will act.
  const list = (ids: readonly string[], prefix = '') => ids.map((id) => `${prefix}${label(id)}`);
  const who =
    whoScope === 'all' ? [t('who.all')]
    : whoScope === 'filter' ? (userFilter.length && filterComplete(userFilter) ? [filterSummary(userFilter, t)] : [])
    : [...list(users), ...list(groups, '@')];
  const what = [
    ...(whatScope === 'all' ? [t('what.all')]
    : whatScope === 'filter' ? (assetFilter.length && filterComplete(assetFilter) ? [filterSummary(assetFilter, t)] : [])
    : [...list(nodes).map((n) => `${n}/`), ...list(assets), ...list(accounts)]),
  ];
  const byName = splitValues(accountNames);
  if (what.length && byName.length) what.push(t('pol.sumAccounts', { names: byName.join(', ') }));
  const prio = Number(priority);
  const prioOk = Number.isInteger(prio) && prio >= 1 && prio <= 1000;
  const rights = ACTIONS.filter((a) => actions.includes(a)).map((a) => t(`action.${a}`));
  const by = protocols.length ? chips.filter((p) => protocols.includes(p)).map((p) => PROTOCOL_NAMES[p] ?? p) : [t('pol.anyProtocol')];
  const when: string[] = [];
  if (addresses.cidrs.length + addresses.ranges.length) when.push(t('pol.sumFrom', { what: [...addresses.cidrs, ...addresses.ranges].join(', ') }));
  if (schedule.length) when.push(schedule.map((w) => `${dayRuns(w.days, (d) => dayName(d).slice(0, 3))} ${w.start}–${w.end}`).join(' ; ') + ` (${zone})`);
  if (from) when.push(t('pol.sumSince', { at: from.replace('T', ' ') }));
  if (until) when.push(t('pol.sumUntil', { at: until.replace('T', ' ') }));
  const confirms = effect === 'allow' && confirmOn;
  const reviewers = [...list(confirmUsers), ...list(confirmGroups, '@')];
  const minutesOk = /^([1-9]|[12][0-9]|30)$/.test(confirmMinutes);
  const missing =
    who.length === 0 ? 'pol.needWho'
    : what.length === 0 ? 'pol.needWhat'
    : actions.length === 0 ? 'policies.noAction'
    : !prioOk ? 'pol.needPriority'
    : schedule.length > 84 ? 'grid.tooManyShort'
    : confirms && (reviewers.length === 0 || !minutesOk) ? 'pol.needReviewer'
    : undefined;

  return (
    <form onSubmit={submit} aria-label={title} className="pol-page">
      <div className="pol-main">
        <div className="pol-id">
          <label>
            <span className="d">{t('policies.name')}</span>
            <input className="box" required maxLength={128} autoFocus spellCheck={false} value={name} placeholder={t('pol.namePh')} onChange={(e) => { setName(e.target.value); }} />
          </label>
          <label>
            <span className="d">{t('policies.description')}</span>
            <input className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
          </label>
          <label className="pol-prio">
            <span className="d">{t('sir.priority')}</span>
            <input className="box num" type="number" min={1} max={1000} value={priority} onChange={(e) => { setPriority(e.target.value); }} />
          </label>
          <label className="check pol-active">
            <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
            {t('policies.active')}
          </label>
        </div>

        <Step n={1} title={t('pol.who')} hint={t('pol.whoHint')}>
          <ScopeTabs label={t('pol.who')} value={whoScope} onChange={setWhoScope} names={{ named: t('who.named'), all: t('who.all'), filter: t('who.filter') }} />
          {whoScope === 'filter' && <FilterEditor id="pol-user-filter" kind="user" value={userFilter} onChange={setUserFilter} />}
          {whoScope === 'named' && (
          <div className="pol-two">
            <div>
              <label htmlFor="pol-users" className="d">
                {t('policies.users')}
              </label>
              <MemberCombo org={org} id="pol-users" label={t('policies.users')} placeholder={t('pol.findUser')} onPick={(id, n) => { named(id, n); setUsers((u) => (u.includes(id) ? u : [...u, id])); }} />
              <Chips ids={users} label={label} onRemove={(id) => { setUsers((u) => u.filter((x) => x !== id)); }} />
            </div>
            <div>
              <label htmlFor="pol-groups" className="d">
                {t('policies.groups')}
              </label>
              <GroupCombo org={org} id="pol-groups" label={t('policies.groups')} placeholder={t('pol.findGroup')} onPick={(id, n) => { named(id, n); setGroups((g) => (g.includes(id) ? g : [...g, id])); }} />
              <Chips ids={groups} label={label} prefix="@" onRemove={(id) => { setGroups((g) => g.filter((x) => x !== id)); }} />
            </div>
          </div>
          )}
        </Step>

        <Step n={2} title={t('pol.what')} hint={t('pol.whatHint')}>
          <ScopeTabs label={t('pol.what')} value={whatScope} onChange={setWhatScope} names={{ named: t('what.named'), all: t('what.all'), filter: t('what.filter') }} />
          {whatScope === 'filter' && <FilterEditor id="pol-asset-filter" kind="asset" value={assetFilter} onChange={setAssetFilter} />}
          {whatScope === 'named' && (
          <>
          <div className="tabs pol-tabs" role="tablist" aria-label={t('pol.what')}>
            {(['assets', 'nodes', 'accounts'] as const).map((k) => {
              const n = k === 'assets' ? assets.length : k === 'nodes' ? nodes.length : accounts.length;
              return (
                <button key={k} type="button" role="tab" aria-selected={tab === k} className={`tab${tab === k ? ' on' : ''}`} onClick={() => { setTab(k); }}>
                  {t(`pol.tab.${k}`)}
                  {n > 0 && <span className="n"> {n}</span>}
                </button>
              );
            })}
          </div>
          <p className="f pol-tabhint">{t(`pol.tabHint.${tab}`)}</p>
          {tab === 'assets' && <AssetSearch org={org} picked={assets} onPick={toggle(setAssets)} />}
          {tab === 'nodes' && (
            <div className="pol-tree">
              <NodeTree
                org={org}
                value=""
                hideAll
                onChange={(id) => { setNodes((v) => (v.includes(id) ? v.filter((x) => x !== id) : [...v, id].slice(0, 100))); }}
                picked={nodes}
                onPick={(id, on) => { setNodes((v) => (on ? [...v, id] : v.filter((x) => x !== id))); }}
              />
            </div>
          )}
          {tab === 'accounts' && <AccountSearch org={org} picked={accounts} onPick={toggle(setAccounts)} />}
          <div className="pol-chosen">
            <Chips ids={nodes} label={(id) => `${label(id)}/`} onRemove={(id) => { setNodes((v) => v.filter((x) => x !== id)); }} />
            <Chips ids={assets} label={label} onRemove={(id) => { setAssets((v) => v.filter((x) => x !== id)); }} />
            <Chips ids={accounts} label={label} onRemove={(id) => { setAccounts((v) => v.filter((x) => x !== id)); }} />
          </div>
          </>
          )}
          <label className="pol-names">
            <span className="d">{t('pol.accountNames')}</span>
            <input className="box" maxLength={2000} spellCheck={false} placeholder="root, postgres" value={accountNames} onChange={(e) => { setAccountNames(e.target.value); }} />
          </label>
        </Step>

        <Step n={3} title={t('pol.rights')} hint={t('pol.rightsHint')}>
          <div className="pol-effect" role="radiogroup" aria-label={t('policies.effect')}>
            {(['allow', 'deny'] as const).map((v) => (
              <button
                key={v}
                type="button"
                role="radio"
                aria-checked={effect === v}
                className={`pol-eff ${v}${effect === v ? ' on' : ''}`}
                onClick={() => {
                  setEffect(v);
                  if (!actionsTouched) setActions(defaultActions(v));
                }}
              >
                <b>{t(`policies.${v}`)}</b>
                <span className="f">{t(`pol.eff.${v}`)}</span>
              </button>
            ))}
          </div>
          <div className="pol-actions" role="group" aria-label={effect === 'allow' ? t('policies.grants') : t('policies.takes')}>
            {ACTIONS.map((a) => (
              <label key={a} className={`pol-act${actions.includes(a) ? ' on' : ''}`}>
                <input
                  type="checkbox"
                  checked={actions.includes(a)}
                  onChange={(e) => {
                    setActionsTouched(true);
                    setActions((cur) => (e.target.checked ? [...cur, a] : cur.filter((x) => x !== a)));
                  }}
                />
                <span>
                  <b>{t(`action.${a}`)}</b>
                  <span className="f">{t(`pol.act.${a}`)}</span>
                </span>
              </label>
            ))}
          </div>
          {actions.length === 0 && (
            <p className="callout bad" role="alert">
              {t('policies.noAction')}
            </p>
          )}
          <div className="pol-protos" role="group" aria-label={t('policies.protocols')}>
            <span className="d">{t('pol.by')}</span>
            <button type="button" className={`kind${protocols.length === 0 ? ' on' : ''}`} aria-pressed={protocols.length === 0} onClick={() => { setProtocols([]); }}>
              {t('pol.anyProtocol')}
            </button>
            {chips.map((p) => {
              const on = protocols.includes(p);
              return (
                <button key={p} type="button" className={`kind${on ? ' on' : ''}`} aria-pressed={on} onClick={() => { setProtocols(on ? protocols.filter((x) => x !== p) : [...protocols, p]); }}>
                  {PROTOCOL_NAMES[p] ?? p}
                </button>
              );
            })}
          </div>
          {effect === 'allow' && (
            <div className="pol-confirm">
              <label className="check">
                <input type="checkbox" checked={confirmOn} onChange={(e) => { setConfirmOn(e.target.checked); }} />
                {t('pol.confirm')}
              </label>
              {confirmOn && (
                <div className="pol-two">
                  <div>
                    <label htmlFor="pol-reviewers" className="d">
                      {t('pol.reviewers')}
                    </label>
                    <MemberCombo org={org} id="pol-reviewers" label={t('pol.reviewers')} placeholder={t('pol.findUser')} onPick={(id, n) => { named(id, n); setConfirmUsers((u) => (u.includes(id) ? u : [...u, id].slice(0, 50))); }} />
                    <Chips ids={confirmUsers} label={label} onRemove={(id) => { setConfirmUsers((u) => u.filter((x) => x !== id)); }} />
                  </div>
                  <div>
                    <label htmlFor="pol-reviewer-groups" className="d">
                      {t('pol.reviewerGroups')}
                    </label>
                    <GroupCombo org={org} id="pol-reviewer-groups" label={t('pol.reviewerGroups')} placeholder={t('pol.findGroup')} onPick={(id, n) => { named(id, n); setConfirmGroups((g) => (g.includes(id) ? g : [...g, id].slice(0, 50))); }} />
                    <Chips ids={confirmGroups} label={label} prefix="@" onRemove={(id) => { setConfirmGroups((g) => g.filter((x) => x !== id)); }} />
                  </div>
                  <label>
                    <span className="d">{t('pol.confirmMinutes')}</span>
                    <input className="box" type="number" min={1} max={30} value={confirmMinutes} onChange={(e) => { setConfirmMinutes(e.target.value); }} />
                  </label>
                </div>
              )}
            </div>
          )}
        </Step>

        <Step n={4} title={t('pol.conditions')} hint={t('policies.conditionsNote')}>
          {!showConditions ? (
            <button type="button" className="btn" onClick={() => { setShowConditions(true); }}>
              + {t('pol.addConditions')}
            </button>
          ) : (
            <div className="pol-cond">
              <label>
                <span className="d">{t('policies.cidrs')}</span>
                <textarea className="box" rows={2} spellCheck={false} placeholder="10.0.0.0/8  10.1.0.1-10.1.0.50" value={cidrs} onChange={(e) => { setCidrs(e.target.value); }} />
              </label>
              <div className="pol-two">
                <label>
                  <span className="d">{t('policies.validFrom')}</span>
                  <input className="box" type="datetime-local" value={from} onChange={(e) => { setFrom(e.target.value); }} />
                </label>
                <label>
                  <span className="d">{t('policies.validUntil')}</span>
                  <input className="box" type="datetime-local" value={until} onChange={(e) => { setUntil(e.target.value); }} />
                </label>
              </div>
              <label>
                <span className="d">{t('policies.timeZone')}</span>
                <input className="box" list="pol-zones" maxLength={64} spellCheck={false} value={zone} onChange={(e) => { setZone(e.target.value); }} />
              </label>
              <datalist id="pol-zones">
                {zones.map((z) => (
                  <option key={z} value={z} />
                ))}
              </datalist>
              <div>
                <span className="d">{t('policies.schedule')}</span>
                <WeekGrid value={schedule} onChange={setSchedule} label={t('policies.schedule')} />
              </div>
            </div>
          )}
        </Step>
      </div>

      <aside className="pol-side" aria-label={t('pol.summary')}>
        <h2>{t('pol.summary')}</h2>
        <p className={`pol-sentence ${effect}`}>
          <span className="pol-verdict">{effect === 'allow' ? t('policies.allow') : t('policies.deny')}</span>
        </p>
        <dl className="pol-sum">
          <dt>{t('pol.sumWho')}</dt>
          <dd>{who.length ? who.join(', ') : <span className="f">{t('pol.nobody')}</span>}</dd>
          <dt>{t('pol.sumWhat')}</dt>
          <dd>{what.length ? what.join(', ') : <span className="f">{t('pol.nothing')}</span>}</dd>
          <dt>{effect === 'allow' ? t('pol.sumGrants') : t('pol.sumTakes')}</dt>
          <dd>{rights.length ? rights.join(', ') : <span className="f">—</span>}</dd>
          <dt>{t('pol.sumBy')}</dt>
          <dd>{by.join(', ')}</dd>
          <dt>{t('pol.sumWhen')}</dt>
          <dd>{when.length ? when.join(' · ') : t('policies.always')}</dd>
          {confirms && (
            <>
              <dt>{t('pol.sumConfirm')}</dt>
              <dd>{reviewers.length ? reviewers.join(', ') : <span className="f">{t('pol.nobody')}</span>}</dd>
            </>
          )}
        </dl>
        {missing && <p className="callout">{t(missing)}</p>}
        {save.isError && <ErrorLine error={save.error} />}
        {del.isError && <ErrorLine error={del.error} />}
        <div className="actions">
          <button className="btn pri" type="submit" disabled={busy || missing !== undefined}>
            {policy ? t('policies.save') : t('common.create')} ↵
          </button>
          <Link className="btn" to="/admin/policies">
            {t('common.cancel')}
          </Link>
          {policy && (
            <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
              {confirming ? t('policies.deleteConfirm') : t('policies.delete')}
            </button>
          )}
        </div>
      </aside>
    </form>
  );
}

/** `/admin/policies/new` (with `?user=…&asset=…&name=…` filled in) and `/admin/policies/:policyId`. */
export function PolicyEditPage() {
  const t = useT();
  const { org } = useSession();
  const { policyId } = useParams();
  const [params] = useSearchParams();
  const orgId = org?.id ?? '';
  const policies = usePolicies(orgId);
  const policy = policyId ? policies.data?.items.find((p) => p.id === policyId) : undefined;
  const preset: Preset | undefined = policyId ? undefined : { name: params.get('name') ?? '', users: params.getAll('user'), assets: params.getAll('asset') };
  return (
    <>
      <div className="head">
        <h1>{policy ? policy.name : t('policies.new')}</h1>
        <span className="d">
          <Link to="/admin/policies">← {t('policies.title')}</Link>
        </span>
      </div>
      {!org ? null : policies.isPending && policyId ? (
        <Loading />
      ) : policies.isError ? (
        <ErrorLine error={policies.error} />
      ) : policyId && !policy ? (
        <p className="d pad">{t('pol.notFound')}</p>
      ) : (
        <Editor key={policyId ?? 'new'} org={orgId} policy={policy} preset={preset} />
      )}
    </>
  );
}
