// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Info } from '../components/Info';
import { useEffect, useMemo, useState, type SyntheticEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { Combo } from '../components/Combo';
import { useAccounts } from '../lib/inventory';
import { useLabels, type Option } from '../lib/policyLabels';
import {
  dayRuns,
  fromLocalInput,
  useAllAssets,
  usePolicies,
  useSimulate,
  type AccessPolicy,
  type Weekday,
} from '../lib/policies';
import { useSession } from '../lib/session';
import type { Key } from '../lib/messages';

/** Chosen items as removable tags, and a select to add one more. */
export function Picker({
  id,
  label,
  options,
  value,
  onChange,
  labelOf,
}: {
  id: string;
  label: string;
  options: readonly Option[];
  value: readonly string[];
  onChange: (v: string[]) => void;
  labelOf: (id: string) => string;
}) {
  const t = useT();
  const rest = options.filter((o) => !value.includes(o.id));
  return (
    <>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <div className="picks">
        {value.map((v) => (
          <button
            key={v}
            type="button"
            className="tag pick"
            aria-label={t('policies.remove', { item: labelOf(v) })}
            onClick={() => { onChange(value.filter((x) => x !== v)); }}
          >
            {labelOf(v)} ×
          </button>
        ))}
        <Combo
          id={id}
          label={label}
          options={rest}
          disabled={rest.length === 0 || value.length >= 100}
          placeholder={t('policies.add')}
          onPick={(v) => { onChange([...value, v]); }}
        />
      </div>
    </>
  );
}

/** Picks one account: first its asset, then the account on it. */
export function AccountSelect({
  org,
  idPrefix,
  assets,
  onPick,
  pickLabel,
}: {
  org: string;
  idPrefix: string;
  assets: readonly Option[];
  onPick: (account: { id: string; protocols: string[] } | undefined) => void;
  pickLabel?: string;
}) {
  const t = useT();
  const [asset, setAsset] = useState('');
  const [account, setAccount] = useState('');
  const accounts = useAccounts(org, asset);
  const all = useAllAssets(org);
  const protocols = all.data?.items.find((a) => a.id === asset)?.protocols.map((p) => p.name) ?? [];
  return (
    <>
      <label htmlFor={`${idPrefix}-asset`} className="d">
        {t('policies.asset')}
      </label>
      <Combo
        id={`${idPrefix}-asset`}
        label={t('policies.asset')}
        options={assets}
        value={asset}
        onPick={(v) => {
          setAsset(v);
          setAccount('');
          onPick(undefined);
        }}
      />
      <label htmlFor={`${idPrefix}-account`} className="d">
        {pickLabel ?? t('policies.account')}
      </label>
      <select
        id={`${idPrefix}-account`}
        className="box"
        value={account}
        disabled={!asset || !accounts.data}
        onChange={(e) => {
          setAccount(e.target.value);
          onPick(e.target.value ? { id: e.target.value, protocols } : undefined);
        }}
      >
        <option value="">—</option>
        {(asset ? (accounts.data?.items ?? []) : []).map((a) => (
          <option key={a.id} value={a.id}>
            {a.username}
          </option>
        ))}
      </select>
    </>
  );
}

/** Asks the server what it would decide for one connection. */
function Simulator({
  org,
  labels,
  names,
  stamp,
}: {
  org: string;
  labels: ReturnType<typeof useLabels>;
  names: Map<string, string>;
  /**
   * The policies as last fetched. Structural sharing keeps the same reference
   * while they are unchanged; a new one makes a shown result stale.
   */
  stamp: unknown;
}) {
  const t = useT();
  const sim = useSimulate(org);
  const { reset } = sim;
  useEffect(() => {
    reset();
  }, [stamp, reset]);
  const [user, setUser] = useState('');
  const [account, setAccount] = useState<{ id: string; protocols: string[] } | undefined>();
  const [protocol, setProtocol] = useState('');
  const [ip, setIp] = useState('');
  const [at, setAt] = useState('');
  const protos = account?.protocols ?? [];
  const proto = protos.includes(protocol) ? protocol : (protos[0] ?? '');
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!account || !proto) return;
    const when = fromLocalInput(at);
    sim.mutate({
      user_id: user,
      account_id: account.id,
      protocol: proto,
      ...(ip.trim() ? { source_ip: ip.trim() } : {}),
      ...(when ? { at: when } : {}),
    });
  };
  const d = sim.data;
  return (
    <form onSubmit={submit} aria-label={t('policies.simulate')} className="form">
      <div className="full sec">
        <b>{t('policies.simulate')}</b>
      </div>
      <label htmlFor="sim-user" className="d">
        {t('policies.user')}
      </label>
      <Combo id="sim-user" label={t('policies.user')} options={labels.users} value={user} onPick={(v) => { setUser(v); sim.reset(); }} />
      <AccountSelect org={org} idPrefix="sim" assets={labels.assets} onPick={(a) => { setAccount(a); sim.reset(); }} />
      <label htmlFor="sim-proto" className="d">
        {t('policies.protocol')}
      </label>
      <select id="sim-proto" className="box" required value={proto} disabled={protos.length === 0} onChange={(e) => { setProtocol(e.target.value); sim.reset(); }}>
        {protos.map((p) => (
          <option key={p} value={p}>
            {p}
          </option>
        ))}
      </select>
      <label htmlFor="sim-ip" className="d">
        {t('policies.sourceIp')}
      </label>
      <input id="sim-ip" className="box" spellCheck={false} maxLength={64} placeholder={t('policies.sourceIpHint')} value={ip} onChange={(e) => { setIp(e.target.value); sim.reset(); }} />
      <label htmlFor="sim-at" className="d">
        {t('policies.at')}
      </label>
      <input id="sim-at" className="box" type="datetime-local" value={at} onChange={(e) => { setAt(e.target.value); sim.reset(); }} />
      {sim.isError && (
        <div className="full">
          <ErrorLine error={sim.error} />
        </div>
      )}
      {d && (
        <p role="status" className={`full callout ${d.decision === 'allow' ? 'go' : 'bad'}`}>
          <b>{d.decision === 'allow' ? t('policies.allowed') : t('policies.denied')}</b> · {t(`reason.${d.reason}` as Key)}
          {d.actions.length > 0 && ` · ${d.actions.map((a) => t(`action.${a}`)).join(', ')}`}
          {d.policy_ids.length > 0 && ` · ${d.policy_ids.map((id) => names.get(id) ?? id).join(', ')}`}
        </p>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={sim.isPending || !user || !account || !proto}>
          {t('policies.simulateRun')} ↵
        </button>
      </div>
    </form>
  );
}

function Conditions({ p }: { p: AccessPolicy }) {
  const t = useT();
  const fmt = useDateFormat();
  const dayName = (d: Weekday) => t(`day.${d}` as Key).slice(0, 3);
  const parts: string[] = [];
  if (p.protocols.length) parts.push(p.protocols.join(' '));
  if (p.source_cidrs.length) parts.push(p.source_cidrs.length === 1 ? (p.source_cidrs[0] ?? '') : t('policies.networks', { n: p.source_cidrs.length }));
  if (p.schedule.length) parts.push(`${p.schedule.map((w) => `${dayRuns(w.days, dayName)} ${w.start}–${w.end}`).join(' ; ')} (${p.time_zone})`);
  if (p.valid_from) parts.push(t('policies.fromShort', { at: fmt.dateTime(p.valid_from) }));
  if (p.valid_until) parts.push(t('policies.untilShort', { at: fmt.dateTime(p.valid_until) }));
  return <>{parts.length ? parts.join(' · ') : <span className="f">{t('policies.always')}</span>}</>;
}

export function PoliciesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const install = permissions.has('installation:organizations:write');
  const canWrite = permissions.has('policies:write') || install;
  const canSimulate = permissions.has('policies:read') || permissions.has('installation:organizations:read');
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const policies = usePolicies(orgId);
  const items = useMemo(() => policies.data?.items ?? [], [policies.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((p) => p.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  const navigate = useNavigate();
  const [params] = useSearchParams();
  // Old links (`?new=1&user=…&asset=…&name=…`) open the new page, filled in.
  const legacy = params.get('new') === '1';
  useEffect(() => {
    if (!legacy) return;
    const next = new URLSearchParams(params);
    next.delete('new');
    void navigate(`/admin/policies/new?${next.toString()}`, { replace: true });
  }, [legacy, params, navigate]);
  const open = (id: string) => { void navigate(`/admin/policies/${id}`); };
  const names = useMemo(() => new Map(items.map((p) => [p.id, p.name])), [items]);
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);
  const allows = items.filter((p) => p.effect === 'allow' && p.status === 'active').length;
  const denies = items.filter((p) => p.effect === 'deny' && p.status === 'active').length;

  return (
    <>
      <div className="head">
        <h1>{t('policies.title')}</h1>
        <span className="d">{t('policies.subtitle', { allow: allows, deny: denies })}</span>
        <Info text={t('policies.rule')} />
        {canWrite && (
          <span className="r">
            <Link className="btn pri" to="/admin/policies/new">
              + {t('policies.new')}
            </Link>
          </span>
        )}
      </div>
      {policies.isError && <ErrorLine error={policies.error} />}
      {policies.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table className="fit">
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('policies.effect')}</th>
                <th>{t('policies.name')}</th>
                <th>{t('policies.who')}</th>
                <th>{t('policies.what')}</th>
                <th>{t('policies.when')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t('policies.none')}
                  </td>
                </tr>
              )}
              {items.map((p) => (
                <tr key={p.id} className="row" {...(canWrite ? { onClick: () => { open(p.id); } } : {})}>
                  <td>
                    <StatusLabel status={p.status} />
                  </td>
                  <td className="wr">
                    <span className={`st ${p.effect === 'allow' ? 'st-go' : 'st-red'}`}>{t(`policies.${p.effect}`)}</span>
                    <div className="f">{p.actions.map((a) => t(`action.${a}`)).join(', ')}</div>
                  </td>
                  <td className="wr">
                    {canWrite ? (
                      <Link className="b link" to={`/admin/policies/${p.id}`} onClick={(e) => { e.stopPropagation(); }}>
                        {p.name}
                      </Link>
                    ) : (
                      <b>{p.name}</b>
                    )}
                    {p.description && <div className="f">{p.description}</div>}
                    {p.managed_by && <div className="f">{t('policies.managed')}</div>}
                  </td>
                  <td className="wr">{[...list(p.subjects.users), ...list(p.subjects.groups).map((g) => `@${g}`)].join(', ')}</td>
                  <td className="tag wr">{[...list(p.targets.nodes).map((n) => `${n}/`), ...list(p.targets.assets), ...list(p.targets.accounts)].join(', ')}</td>
                  <td className="d wr">
                    <Conditions p={p} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {canSimulate && (
        <div className="pn pad-top">
          <Simulator org={orgId} labels={labels} names={names} stamp={policies.data} />
        </div>
      )}
    </>
  );
}
