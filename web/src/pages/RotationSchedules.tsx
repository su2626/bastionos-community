// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useLabels } from '../lib/policyLabels';
import {
  RUN_STATUSES,
  useRuns,
  useScheduleAccounts,
  useScheduleActions,
  useSchedules,
  useSecretsAutopilot,
  windowText,
  type RotationRun,
  type RotationRunStatus,
  type RotationSchedule,
  type RotationScheduleInput,
} from '../lib/rotationSchedules';
import { useSession } from '../lib/session';
import { AccountSelect, Picker } from './Policies';

type Labels = ReturnType<typeof useLabels>;

const clamp = (v: string, lo: number, hi: number, def: number) => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) && n >= lo && n <= hi ? n : def;
};

function ScheduleEditor({ org, schedule, labels, onDone }: { org: string; schedule: RotationSchedule | undefined; labels: Labels; onDone: () => void }) {
  const t = useT();
  const { save, remove } = useScheduleActions(org);
  const [name, setName] = useState(schedule?.name ?? '');
  const [description, setDescription] = useState(schedule?.description ?? '');
  const [active, setActive] = useState((schedule?.status ?? 'active') === 'active');
  const [all, setAll] = useState(schedule?.targets.all ?? false);
  const [nodes, setNodes] = useState<string[]>(schedule?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(schedule?.targets.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(schedule?.targets.accounts ?? []);
  const [pendingAccount, setPendingAccount] = useState<string | undefined>();
  const [interval, setInterval] = useState(String(schedule?.interval_days ?? 90));
  const [anyTime, setAnyTime] = useState((schedule?.window.hours ?? 24) >= 24);
  const [start, setStart] = useState(String(schedule && schedule.window.hours < 24 ? schedule.window.start_hour : 1));
  const [hours, setHours] = useState(String(schedule && schedule.window.hours < 24 ? schedule.window.hours : 4));
  const [length, setLength] = useState(String(schedule?.password_length ?? 24));
  const types = schedule?.credential_types ?? ['password'];
  const [passwords, setPasswords] = useState(types.includes('password'));
  const [keys, setKeys] = useState(types.includes('ssh_key'));
  // A new schedule rotates everywhere; one saved before ADR-0139, on Unix hosts.
  const systems = schedule ? (schedule.systems ?? ['unix']) : (['unix', 'windows', 'database'] as const);
  const [unix, setUnix] = useState(systems.includes('unix'));
  const [windows, setWindows] = useState(systems.includes('windows'));
  const [databases, setDatabases] = useState(systems.includes('database'));
  const [confirming, setConfirming] = useState(false);
  const busy = save.isPending || remove.isPending;
  const noTarget = !all && nodes.length + assets.length + accounts.length === 0;
  const noType = !passwords && !keys;
  const noSystem = !unix && !windows && !databases;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (noTarget || noType || noSystem) return;
    remove.reset();
    const body: RotationScheduleInput = {
      name: name.trim(),
      description,
      status: active ? 'active' : 'disabled',
      targets: all ? { all: true } : { nodes, assets, accounts },
      interval_days: clamp(interval, 1, 365, 90),
      window: anyTime ? { start_hour: 0, hours: 24 } : { start_hour: clamp(start, 0, 23, 1), hours: clamp(hours, 1, 23, 4) },
      password_length: clamp(length, 16, 64, 24),
      credential_types: [...(passwords ? (['password'] as const) : []), ...(keys ? (['ssh_key'] as const) : [])],
      systems: [...(unix ? (['unix'] as const) : []), ...(windows ? (['windows'] as const) : []), ...(databases ? (['database'] as const) : [])],
    };
    save.mutate({ ...(schedule ? { id: schedule.id } : {}), body }, { onSuccess: onDone });
  };
  const destroy = () => {
    if (!schedule) return;
    save.reset();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    remove.mutate(schedule.id, { onSuccess: onDone });
  };
  const title = schedule ? t('rsch.editTitle', { name: schedule.name }) : t('rsch.new');

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
      </div>
      <label htmlFor="rs-name" className="d">
        {t('rsch.name')}
      </label>
      <input id="rs-name" className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="rs-desc" className="d">
        {t('rsch.description')}
      </label>
      <input id="rs-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('rsch.active')}
      </label>

      <div className="full sec">
        <b>{t('rsch.accounts')}</b>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={all} onChange={(e) => { setAll(e.target.checked); }} />
        {t('rsch.allAccounts')}
      </label>
      {!all && (
        <>
          <Picker id="rs-nodes" label={t('policies.nodes')} options={labels.nodes} value={nodes} onChange={setNodes} labelOf={labels.label} />
          <Picker id="rs-assets" label={t('policies.assets')} options={labels.assets} value={assets} onChange={setAssets} labelOf={labels.label} />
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
          <AccountSelect org={org} idPrefix="rs-acc" assets={labels.assets} onPick={(a) => { setPendingAccount(a?.id); }} pickLabel={t('policies.accountOn')} />
          <span />
          <span>
            <button
              className="btn"
              type="button"
              disabled={!pendingAccount || accounts.includes(pendingAccount) || accounts.length >= 500}
              onClick={() => { if (pendingAccount) setAccounts((a) => [...a, pendingAccount]); }}
            >
              + {t('policies.addAccount')}
            </button>
          </span>
          {noTarget && (
            <p className="full callout bad" role="alert">
              {t('rsch.noTarget')}
            </p>
          )}
        </>
      )}
      <span />
      <label className="check">
        <input type="checkbox" checked={passwords} onChange={(e) => { setPasswords(e.target.checked); }} />
        {t('rsch.passwords')}
      </label>
      <span />
      <label className="check">
        <input type="checkbox" checked={keys} onChange={(e) => { setKeys(e.target.checked); }} />
        {t('rsch.keys')}
      </label>
      {noType && (
        <p className="full callout bad" role="alert">
          {t('rsch.noType')}
        </p>
      )}
      <span className="d">{t('rsch.systems')}</span>
      <span className="checks">
        <label className="check">
          <input type="checkbox" checked={unix} onChange={(e) => { setUnix(e.target.checked); }} />
          {t('rsch.unix')}
        </label>
        <label className="check">
          <input type="checkbox" checked={windows} onChange={(e) => { setWindows(e.target.checked); }} />
          {t('rsch.windows')}
        </label>
        <label className="check">
          <input type="checkbox" checked={databases} onChange={(e) => { setDatabases(e.target.checked); }} />
          {t('rsch.databases')}
        </label>
      </span>
      {noSystem && (
        <p className="full callout bad" role="alert">
          {t('rsch.noSystem')}
        </p>
      )}
      <p className="full f">{t('rsch.scopeNote')}</p>

      <div className="full sec">
        <b>{t('rsch.when')}</b>
      </div>
      <label htmlFor="rs-interval" className="d">
        {t('rsch.interval')}
      </label>
      <span>
        <input id="rs-interval" className="box hm" type="number" min={1} max={365} required value={interval} onChange={(e) => { setInterval(e.target.value); }} />{' '}
        <span className="f">{t('rsch.intervalNote')}</span>
      </span>
      <span />
      <label className="check">
        <input type="checkbox" checked={anyTime} onChange={(e) => { setAnyTime(e.target.checked); }} />
        {t('rsch.anyTime')}
      </label>
      {!anyTime && (
        <>
          <label htmlFor="rs-start" className="d">
            {t('rsch.windowStart')}
          </label>
          <input id="rs-start" className="box hm" type="number" min={0} max={23} required value={start} onChange={(e) => { setStart(e.target.value); }} />
          <label htmlFor="rs-hours" className="d">
            {t('rsch.windowHours')}
          </label>
          <span>
            <input id="rs-hours" className="box hm" type="number" min={1} max={23} required value={hours} onChange={(e) => { setHours(e.target.value); }} />{' '}
            <span className="f">{t('rsch.windowNote')}</span>
          </span>
        </>
      )}
      <label htmlFor="rs-length" className="d">
        {t('rsch.length')}
      </label>
      <input id="rs-length" className="box hm" type="number" min={16} max={64} required value={length} onChange={(e) => { setLength(e.target.value); }} />
      <p className="full f">{t('rsch.ownerNote')}</p>

      {save.isError && (
        <div className="full">
          <ErrorLine error={save.error} />
        </div>
      )}
      {remove.isError && (
        <div className="full">
          <ErrorLine error={remove.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy || noTarget || noType || noSystem}>
          {schedule ? t('rsch.save') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        {schedule && (
          <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
            {confirming ? t('rsch.deleteConfirm') : t('rsch.delete')}
          </button>
        )}
      </div>
    </form>
  );
}

function RunStatus({ status }: { status: RotationRunStatus }) {
  const t = useT();
  const tone = status === 'succeeded' ? 'st-go' : status === 'failed' || status === 'refused' ? 'st-red' : status === 'uncertain' ? 'st-amb' : 'st-off';
  return <span className={`st ${tone}`}>{t(`rsch.run.${status}` as Key)}</span>;
}

function RunsTable({ runs, showSchedule }: { runs: readonly RotationRun[]; showSchedule: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  return (
    <table>
      <thead>
        <tr>
          <th>{t('rsch.runAt')}</th>
          <th>{t('rotation.state')}</th>
          <th>{t('rsch.account')}</th>
          {showSchedule && <th>{t('rsch.schedule')}</th>}
          <th>{t('rotation.reason')}</th>
        </tr>
      </thead>
      <tbody>
        {runs.length === 0 && (
          <tr>
            <td colSpan={showSchedule ? 5 : 4} className="empty">
              {t('rsch.noRuns')}
            </td>
          </tr>
        )}
        {runs.map((r) => (
          <tr key={r.id}>
            <td className="d">{fmt.stamp(r.created_at)}</td>
            <td>
              <RunStatus status={r.status} />
            </td>
            <td>
              {r.username}@{r.asset_name}
            </td>
            {showSchedule && <td>{r.schedule_name}</td>}
            <td className="d">{r.reason ?? ''}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** A schedule's accounts and runs, and running it now. */
function ScheduleDetail({
  org,
  schedule: s,
  editable,
  deletable,
  onEdit,
  onClose,
}: {
  org: string;
  schedule: RotationSchedule;
  editable: boolean;
  deletable: boolean;
  onEdit: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const { run, remove } = useScheduleActions(org);
  const [confirming, setConfirming] = useState(false);
  const accounts = useScheduleAccounts(org, s.id);
  const runs = useRuns(org, s.id, '');
  const accountItems = accounts.data?.pages.flatMap((p) => p.items) ?? [];
  const runItems = runs.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <section aria-label={s.name} className="form">
      <div className="full sec">
        <b>{s.name}</b> <StatusLabel status={s.status} />
      </div>
      {s.description && <p className="full f">{s.description}</p>}
      <span className="d">{t('rsch.owner')}</span>
      <span>{s.owner.name}</span>
      <span className="d">{t('rsch.scanned')}</span>
      <span>{s.scanned_at ? fmt.stamp(s.scanned_at) : t('rsch.notScanned')}</span>
      {run.isSuccess && <p className="full callout">{t('rsch.runQueued')}</p>}
      {run.isError && (
        <div className="full">
          <ErrorLine error={run.error} />
        </div>
      )}
      {remove.isError && (
        <div className="full">
          <ErrorLine error={remove.error} />
        </div>
      )}
      <div className="full actions">
        {editable && (
          <>
            <button className="btn pri" type="button" disabled={run.isPending || s.status !== 'active'} onClick={() => { run.mutate(s.id); }}>
              {t('rsch.runNow')}
            </button>
            <button className="btn" type="button" onClick={onEdit}>
              {t('rsch.edit')}
            </button>
          </>
        )}
        <button className="btn" type="button" onClick={onClose}>
          {t('common.close')}
        </button>
        {/* Deleting stays open once the license ends: it starts nothing. */}
        {deletable && !editable && (
          <button
            className="btn kill"
            type="button"
            disabled={remove.isPending}
            onClick={() => {
              if (!confirming) {
                setConfirming(true);
                return;
              }
              remove.mutate(s.id, { onSuccess: onClose });
            }}
          >
            {confirming ? t('rsch.deleteConfirm') : t('rsch.delete')}
          </button>
        )}
      </div>
      <div className="full sec">
        <b>{t('rsch.coveredAccounts')}</b>
      </div>
      <div className="full wrap">
        {accounts.isError && <ErrorLine error={accounts.error} />}
        <table>
          <thead>
            <tr>
              <th>{t('rsch.account')}</th>
              <th>{t('rsch.lastSuccess')}</th>
              <th>{t('rsch.nextDue')}</th>
            </tr>
          </thead>
          <tbody>
            {accountItems.length === 0 && (
              <tr>
                <td colSpan={3} className="empty">
                  {s.scanned_at ? t('rsch.noAccounts') : t('rsch.notScanned')}
                </td>
              </tr>
            )}
            {accountItems.map((a) => (
              <tr key={a.account_id}>
                <td>
                  {a.username}@{a.asset_name}
                </td>
                <td className="d">{a.last_success_at ? fmt.stamp(a.last_success_at) : '—'}</td>
                <td className="d">{a.open_run_id ? t('rsch.inProgress') : fmt.stamp(a.next_due_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {accounts.hasNextPage && (
          <button type="button" className="btn" disabled={accounts.isFetchingNextPage} onClick={() => void accounts.fetchNextPage()}>
            {t('areq.more')}
          </button>
        )}
      </div>
      <div className="full sec">
        <b>{t('rsch.runs')}</b>
      </div>
      <div className="full wrap">
        {runs.isError && <ErrorLine error={runs.error} />}
        <RunsTable runs={runItems} showSchedule={false} />
        {runs.hasNextPage && (
          <button type="button" className="btn" disabled={runs.isFetchingNextPage} onClick={() => void runs.fetchNextPage()}>
            {t('areq.more')}
          </button>
        )}
      </div>
    </section>
  );
}

/** The rotation schedules of the organization (Secrets Autopilot, premium). */
export function RotationSchedulesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useSecretsAutopilot();
  const entitled = module?.entitled ?? false;
  const editable = permissions.has('secrets:write') && entitled;
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const schedules = useSchedules(orgId, module !== undefined);
  const items = useMemo(() => schedules.data?.pages.flatMap((p) => p.items) ?? [], [schedules.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((s) => s.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  const [status, setStatus] = useState<RotationRunStatus | ''>('');
  const runs = useRuns(orgId, '', status, module !== undefined);
  const runItems = runs.data?.pages.flatMap((p) => p.items) ?? [];
  // What is open belongs to the organization it was opened in.
  const [opened, setOpened] = useState<{ org: string; id: string; edit: boolean } | null>(null);
  const current = opened?.org === orgId ? opened : null;
  const open = (id: string, edit: boolean) => { setOpened({ org: orgId, id, edit }); };
  const selected = current && current.id !== 'new' ? items.find((s) => s.id === current.id) : undefined;
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);

  if (!module) {
    return (
      <>
        <div className="head">
          <h1>{t('rsch.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{t('rsch.notAvailable')}</p>
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head">
        <h1>{t('rsch.title')}</h1>
        <span className="d">{t('rsch.subtitle')}</span>
        {editable && current === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { open('new', true); }}>
              + {t('rsch.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{entitled ? t('rsch.rule') : t('rsch.readOnly')}</p>
      </div>
      {editable && current?.edit && (current.id === 'new' || selected) && (
        <div className="pn">
          <ScheduleEditor key={`${orgId}:${current.id}`} org={orgId} schedule={selected} labels={labels} onDone={() => { setOpened(null); }} />
        </div>
      )}
      {selected && !(editable && current?.edit) && (
        <div className="pn">
          <ScheduleDetail
            key={selected.id}
            org={orgId}
            schedule={selected}
            editable={editable}
            deletable={permissions.has('secrets:write')}
            onEdit={() => { open(selected.id, true); }}
            onClose={() => { setOpened(null); }}
          />
        </div>
      )}
      {schedules.isError && <ErrorLine error={schedules.error} />}
      {schedules.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('rsch.name')}</th>
                <th>{t('rsch.accounts')}</th>
                <th>{t('rsch.when')}</th>
                <th>{t('rsch.owner')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={5} className="empty">
                    {t('rsch.none')}
                  </td>
                </tr>
              )}
              {items.map((s) => (
                <tr key={s.id} className={`row${current?.id === s.id ? ' sel' : ''}`} onClick={() => { open(s.id, false); }}>
                  <td>
                    <StatusLabel status={s.status} />
                  </td>
                  <td>
                    <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); open(s.id, false); }}>
                      {s.name}
                    </button>
                    {s.description && <div className="f">{s.description}</div>}
                  </td>
                  <td>
                    <span className="tag">
                      {s.targets.all ? t('rsch.everything') : [...list(s.targets.nodes).map((n) => `${n}/`), ...list(s.targets.assets), ...list(s.targets.accounts)].join(', ')}
                    </span>
                  </td>
                  <td className="d">
                    {t('rsch.every', { n: s.interval_days })}
                    {windowText(s.window) ? ` · ${windowText(s.window) ?? ''}` : ''}
                  </td>
                  <td>{s.owner.name}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {schedules.hasNextPage && (
            <p className="pad">
              <button type="button" className="btn" disabled={schedules.isFetchingNextPage} onClick={() => void schedules.fetchNextPage()}>
                {t('areq.more')}
              </button>
            </p>
          )}
        </div>
      )}
      <div className="head">
        <h2>{t('rsch.runs')}</h2>
        <span className="r">
          <label htmlFor="rs-status" className="d">
            {t('rotation.state')}
          </label>{' '}
          <select id="rs-status" className="box" value={status} onChange={(e) => { setStatus(e.target.value as RotationRunStatus | ''); }}>
            <option value="">{t('rsch.allStatuses')}</option>
            {RUN_STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(`rsch.run.${s}` as Key)}
              </option>
            ))}
          </select>
        </span>
      </div>
      <div className="wrap">
        {runs.isError && <ErrorLine error={runs.error} />}
        <RunsTable runs={runItems} showSchedule />
        {runs.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={runs.isFetchingNextPage} onClick={() => void runs.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}
