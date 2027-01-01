// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { FilterEditor } from '../components/FilterEditor';
import { filterComplete, filterSummary, orgsComplete, type OrgCondition } from '../lib/attrFilter';
import { GroupCombo } from '../components/GroupCombo';
import { Combo } from '../components/Combo';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { WeekGrid } from '../components/WeekGrid';
import { useDebounced } from '../lib/debounce';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useAllOrganizations, useUserSearch } from '../lib/orgs';
import { dayRuns, splitAddresses, type ScheduleWindow, type Weekday } from '../lib/policies';
import { useSession } from '../lib/session';
import {
  SIGN_IN_ACTIONS,
  SIGN_IN_CLIENTS,
  useCheckSignInRules,
  useDeleteSignInRule,
  useSaveSignInRule,
  useSignInRules,
  type SignInClient,
  type SignInCondition,
  type SignInRule,
  type SignInRuleAction,
} from '../lib/signIn';

/*
 * Sign-in rules (ADR-0137): who may sign in to BastionOS, from where, when
 * and with which client; a review rule holds the sign-in until one of its
 * reviewers confirms it. Installation-wide, tried in priority order.
 */

const ACTION_CLASS: Record<SignInRuleAction, string> = { allow: 'st-go', deny: 'st-red', review: 'st-amb', notify: 'st-amb' };

type Who = 'all' | 'named' | 'filter';

interface Named {
  id: string;
  label: string;
}

/** A user picker over the whole installation, searched as the user types. */
function UserCombo({ id, label, onPick }: { id: string; label: string; onPick: (u: Named) => void }) {
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useUserSearch(q);
  const options = (found.data?.items ?? []).map((u) => ({
    id: u.id,
    label: u.display_name && u.display_name !== u.username ? `${u.username} · ${u.display_name}` : u.username,
  }));
  return (
    <Combo
      id={id}
      label={label}
      options={options}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      onPick={(picked) => {
        const o = options.find((x) => x.id === picked);
        if (o) onPick(o);
      }}
    />
  );
}

function Chips({ items, onRemove, prefix = '' }: { items: Named[]; onRemove: (id: string) => void; prefix?: string }) {
  const t = useT();
  return (
    <span className="chips">
      {items.map((x) => (
        <span key={x.id} className="tag">
          {prefix}
          {x.label}{' '}
          <button type="button" className="b" aria-label={t('sir.remove', { name: x.label })} onClick={() => { onRemove(x.id); }}>
            ×
          </button>
        </span>
      ))}
    </span>
  );
}

function userLabel(u: { id: string; username: string; display_name?: string }): Named {
  return { id: u.id, label: u.username || u.id.slice(0, 8) };
}

function Editor({ rule, onDone }: { rule: SignInRule | undefined; onDone: () => void }) {
  const t = useT();
  const { org } = useSession();
  const save = useSaveSignInRule();
  const orgs = useAllOrganizations();
  const del = useDeleteSignInRule();
  const [name, setName] = useState(rule?.name ?? '');
  const [status, setStatus] = useState(rule?.status ?? 'active');
  const [priority, setPriority] = useState(String(rule?.priority ?? 50));
  const [action, setAction] = useState<SignInRuleAction>(rule?.action ?? 'allow');
  const [who, setWho] = useState<Who>(rule?.all_users ? 'all' : (rule?.user_filter.length ?? 0) > 0 ? 'filter' : 'named');
  const [filter, setFilter] = useState<OrgCondition[]>(rule?.user_filter ?? []);
  const [users, setUsers] = useState<Named[]>((rule?.users ?? []).map(userLabel));
  const [groups, setGroups] = useState<Named[]>((rule?.groups ?? []).map((g) => ({ id: g.id, label: g.name || g.id.slice(0, 8) })));
  const [clients, setClients] = useState<SignInClient[]>(rule?.clients ?? []);
  const [cidrs, setCidrs] = useState([...(rule?.source_cidrs ?? []), ...(rule?.source_ranges ?? [])].join('\n'));
  const [zone, setZone] = useState(rule?.time_zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone);
  const [schedule, setSchedule] = useState<ScheduleWindow[]>(rule?.schedule ?? []);
  const [reviewers, setReviewers] = useState<Named[]>((rule?.reviewers ?? []).map(userLabel));
  const [minutes, setMinutes] = useState(String(rule?.review_minutes ?? 5));
  const add = (list: Named[], x: Named) => (list.some((y) => y.id === x.id) ? list : [...list, x]);
  const prio = Number(priority);
  const mins = Number(minutes);
  const valid =
    name.trim() !== '' &&
    Number.isInteger(prio) && prio >= 1 && prio <= 1000 &&
    (who === 'all' || (who === 'named' ? users.length + groups.length > 0 : filter.length > 0 && filterComplete(filter) && orgsComplete(filter))) &&
    schedule.length <= 84 &&
    (action !== 'review' || (reviewers.length > 0 && Number.isInteger(mins) && mins >= 1 && mins <= 30)) &&
    (action !== 'notify' || reviewers.length > 0);
  const addresses = splitAddresses(cidrs);
  const told = action === 'review' || action === 'notify';

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    save.mutate(
      {
        ...(rule ? { id: rule.id } : {}),
        body: {
          name: name.trim(),
          status,
          priority: prio,
          action,
          all_users: who === 'all',
          users: who === 'named' ? users.map((u) => u.id) : [],
          groups: who === 'named' ? groups.map((g) => g.id) : [],
          user_filter: who === 'filter' ? (filter as SignInCondition[]) : [],
          clients,
          source_cidrs: addresses.cidrs,
          source_ranges: addresses.ranges,
          time_zone: zone.trim() || 'UTC',
          schedule,
          reviewers: told ? reviewers.map((r) => r.id) : [],
          ...(action === 'review' ? { review_minutes: mins } : {}),
          ...(rule ? { version: rule.version } : {}),
        },
      },
      { onSuccess: onDone },
    );
  };

  return (
    <form className="form" aria-label={rule ? t('sir.edit', { name: rule.name }) : t('sir.new')} onSubmit={submit}>
      <div className="full sec">
        <b>{rule ? t('sir.edit', { name: rule.name }) : t('sir.new')}</b>
      </div>
      <label htmlFor="sir-name" className="d">{t('policies.name')}</label>
      <input id="sir-name" className="box" maxLength={128} required value={name} onChange={(e) => { setName(e.target.value); }} />

      <span className="d">{t('sir.action')}</span>
      <span className="tabs" role="group" aria-label={t('sir.action')}>
        {SIGN_IN_ACTIONS.map((a) => (
          <button key={a} type="button" className={`tab${a === action ? ' on' : ''}`} aria-pressed={a === action} onClick={() => { setAction(a); }}>
            {t(`sir.action.${a}`)}
          </button>
        ))}
      </span>

      <label htmlFor="sir-priority" className="d">{t('sir.priority')}</label>
      <input id="sir-priority" className="box num" type="number" min={1} max={1000} value={priority} onChange={(e) => { setPriority(e.target.value); }} />

      <span className="d">{t('sir.who')}</span>
      <div className="who">
        <span className="tabs" role="group" aria-label={t('sir.who')}>
          {(['all', 'named', 'filter'] as const).map((w) => (
            <button key={w} type="button" className={`tab${w === who ? ' on' : ''}`} aria-pressed={w === who} onClick={() => { setWho(w); }}>
              {t(`who.${w}`)}
            </button>
          ))}
        </span>
        {who === 'filter' && (
          <>
            {rule?.to_confirm && <p className="callout">{t('sir.toConfirmHelp')}</p>}
            <FilterEditor
              id="sir-filter"
              kind="user"
              value={filter}
              onChange={setFilter}
              orgs={{ options: (orgs.data?.items ?? []).map((o) => ({ id: o.id, label: o.display_name })), ...(org ? { first: org.id } : {}) }}
            />
          </>
        )}
        {who === 'named' && (
          <>
            <Chips items={users} onRemove={(id) => { setUsers((l) => l.filter((x) => x.id !== id)); }} />
            <Chips items={groups} prefix="@" onRemove={(id) => { setGroups((l) => l.filter((x) => x.id !== id)); }} />
            <UserCombo id="sir-user" label={t('sir.addUser')} onPick={(u) => { setUsers((l) => add(l, u)); }} />
            {org && (
              <GroupCombo org={org.id} id="sir-group" label={t('sir.addGroup')} placeholder={t('sir.addGroup')} onPick={(id, label) => { setGroups((l) => add(l, { id, label })); }} />
            )}
          </>
        )}
      </div>

      <span className="d">{t('sir.clients')}</span>
      <span className="checks">
        {SIGN_IN_CLIENTS.map((c) => (
          <label key={c} className="check">
            <input
              type="checkbox"
              checked={clients.includes(c)}
              onChange={(e) => { setClients((l) => (e.target.checked ? SIGN_IN_CLIENTS.filter((x) => x === c || l.includes(x)) : l.filter((x) => x !== c))); }}
            />{' '}
            {t(`sir.client.${c}`)}
          </label>
        ))}
        {clients.length === 0 && <span className="f"> {t('sir.anyClient')}</span>}
      </span>

      <label htmlFor="sir-cidrs" className="d">{t('policies.cidrs')}</label>
      <textarea id="sir-cidrs" className="box" rows={2} spellCheck={false} placeholder="10.0.0.0/8  10.1.0.1-10.1.0.50" value={cidrs} onChange={(e) => { setCidrs(e.target.value); }} />

      <label htmlFor="sir-zone" className="d">{t('policies.timeZone')}</label>
      <input id="sir-zone" className="box" maxLength={64} spellCheck={false} value={zone} onChange={(e) => { setZone(e.target.value); }} />

      <span className="d">{t('policies.schedule')}</span>
      <WeekGrid value={schedule} onChange={setSchedule} label={t('policies.schedule')} />

      {told && (
        <>
          <span className="d">{action === 'notify' ? t('sir.notified') : t('sir.reviewers')}</span>
          <div>
            <Chips items={reviewers} onRemove={(id) => { setReviewers((l) => l.filter((x) => x.id !== id)); }} />
            <UserCombo id="sir-reviewer" label={t('sir.addReviewer')} onPick={(u) => { setReviewers((l) => add(l, u)); }} />
          </div>
        </>
      )}
      {action === 'review' && (
        <>
          <label htmlFor="sir-minutes" className="d">{t('sir.minutes')}</label>
          <input id="sir-minutes" className="box num" type="number" min={1} max={30} value={minutes} onChange={(e) => { setMinutes(e.target.value); }} />
        </>
      )}

      <label className="full check">
        <input type="checkbox" checked={status === 'active'} onChange={(e) => { setStatus(e.target.checked ? 'active' : 'disabled'); }} /> {t('sir.active')}
      </label>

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
        <button className="btn pri" type="submit" disabled={!valid || save.isPending}>
          {t('common.save')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        {rule && (
          <span className="r">
            <DeleteButton label={t('common.delete')} confirm={t('sir.deleteConfirm', { name: rule.name })} busy={del.isPending} onDelete={() => { del.mutate(rule.id, { onSuccess: onDone }); }} />
          </span>
        )}
      </div>
    </form>
  );
}

/** What the rules decide for one user, address and client. */
function Check() {
  const t = useT();
  const check = useCheckSignInRules();
  const [user, setUser] = useState<Named | null>(null);
  const [ip, setIp] = useState('');
  const [client, setClient] = useState<SignInClient>('console');
  const d = check.data;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!user) return;
    check.mutate({ user_id: user.id, client, ...(ip.trim() ? { source_ip: ip.trim() } : {}) });
  };
  return (
    <form className="form" aria-label={t('sir.check')} onSubmit={submit}>
      <div className="full sec">
        <b>{t('sir.check')}</b>
      </div>
      <span className="d">{t('policies.user')}</span>
      <div>
        {user && <span className="tag">{user.label}</span>}
        <UserCombo id="sir-check-user" label={t('policies.user')} onPick={(u) => { setUser(u); check.reset(); }} />
      </div>
      <label htmlFor="sir-check-ip" className="d">{t('sir.address')}</label>
      <input id="sir-check-ip" className="box" maxLength={64} spellCheck={false} placeholder="192.0.2.10" value={ip} onChange={(e) => { setIp(e.target.value); check.reset(); }} />
      <label htmlFor="sir-check-client" className="d">{t('sir.clients')}</label>
      <select id="sir-check-client" className="box" value={client} onChange={(e) => { setClient(e.target.value as SignInClient); check.reset(); }}>
        {SIGN_IN_CLIENTS.map((c) => (
          <option key={c} value={c}>
            {t(`sir.client.${c}`)}
          </option>
        ))}
      </select>
      {check.isError && (
        <div className="full">
          <ErrorLine error={check.error} />
        </div>
      )}
      {d && (
        <p role="status" className={`full callout ${d.action === 'deny' ? 'bad' : d.action === 'allow' ? 'go' : ''}`}>
          <b>{t(`sir.action.${d.action}`)}</b> {d.rule_name ? `· ${d.rule_name}` : `· ${t('sir.noRule')}`}
        </p>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={!user || check.isPending}>
          {t('policies.simulateRun')} ↵
        </button>
      </div>
    </form>
  );
}

export function SignInRulesPage() {
  const t = useT();
  const { permissions } = useSession();
  const canWrite = permissions.has('installation:users:write');
  const rules = useSignInRules(permissions.has('installation:users:read'));
  const items = rules.data?.items ?? [];
  const [editing, setEditing] = useState<string | null>(null);
  const [info, setInfo] = useState(false);
  const editingRule = editing && editing !== 'new' ? items.find((r) => r.id === editing) : undefined;
  const dayName = (d: Weekday) => t(`day.${d}` as Key);
  const when = (r: SignInRule) =>
    [
      r.clients.length ? r.clients.map((c) => t(`sir.client.${c}`)).join(', ') : '',
      [...r.source_cidrs, ...r.source_ranges].join(' '),
      r.schedule.map((w) => `${dayRuns(w.days, (d) => dayName(d).slice(0, 3))} ${w.start}–${w.end}`).join(' ; '),
    ]
      .filter((x) => x !== '')
      .join(' · ');

  return (
    <>
      <div className="head">
        <h1>{t('sir.title')}</h1>
        <button type="button" className="b link d" aria-expanded={info} aria-label={t('sir.info')} onClick={() => { setInfo((v) => !v); }}>
          ⓘ
        </button>
        {canWrite && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('sir.new')}
            </button>
          </span>
        )}
      </div>
      {info && <p className="pad f">{t('sir.help')}</p>}
      {rules.data?.ignored && (
        <div className="pad">
          <p className="callout bad">{t('sir.ignored')}</p>
        </div>
      )}
      {editing !== null && (editing === 'new' || editingRule) && (
        <div className="pn">
          <Editor key={editing} rule={editingRule} onDone={() => { setEditing(null); }} />
        </div>
      )}
      {rules.isError && <ErrorLine error={rules.error} />}
      {rules.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th className="num">{t('sir.priority')}</th>
                <th>{t('sir.action')}</th>
                <th>{t('policies.name')}</th>
                <th>{t('sir.who')}</th>
                <th>{t('sir.when')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t('sir.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => (
                <tr key={r.id} className={`row${editing === r.id ? ' sel' : ''}`} {...(canWrite ? { onClick: () => { setEditing(r.id); } } : {})}>
                  <td>
                    <StatusLabel status={r.status} />
                  </td>
                  <td className="num">{r.priority}</td>
                  <td>
                    <span className={`st ${ACTION_CLASS[r.action]}`}>{t(`sir.action.${r.action}`)}</span>
                    {(r.action === 'review' || r.action === 'notify') && <div className="f">{r.reviewers.map((u) => u.username).join(', ')}</div>}
                  </td>
                  <td>
                    {canWrite ? (
                      <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setEditing(r.id); }}>
                        {r.name}
                      </button>
                    ) : (
                      <b>{r.name}</b>
                    )}
                  </td>
                  <td>
                    {r.all_users ? (
                      <span className="f">{t('sir.everyone')}</span>
                    ) : r.user_filter.length > 0 ? (
                      <>
                        {filterSummary(r.user_filter, t, r.filter_organizations)}
                        {r.to_confirm && <div className="hi">{t('sir.toConfirm')}</div>}
                      </>
                    ) : (
                      [...r.users.map((u) => u.username), ...r.groups.map((g) => `@${g.name}`)].join(', ')
                    )}
                  </td>
                  <td className="tag">{when(r) || <span className="f">{t('sir.always')}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="pn pad-top">
        <Check />
      </div>
    </>
  );
}
