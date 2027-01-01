// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Fragment, useEffect, useMemo, useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { Combo } from '../components/Combo';
import { useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { splitList } from '../lib/policies';
import {
  COMMAND_ACTIONS,
  COMMAND_MATCHES,
  COMMAND_PROTOCOLS,
  splitPatterns,
  useCommandPolicies,
  useDeleteCommandPolicy,
  useSaveCommandPolicy,
  useSimulateCommand,
  type CommandPolicy,
  type CommandPolicyAction,
  type CommandPolicyInput,
  type CommandPolicyMatch,
} from '../lib/commandPolicies';
import { AccountSelect, Picker } from './Policies';
import { useLabels } from '../lib/policyLabels';

type Labels = ReturnType<typeof useLabels>;

const ACTION_CLASS: Record<CommandPolicyAction, string> = { deny: 'st-red', alert: 'st-amb', allow: 'st-go', review: 'st-amb' };

/** Creates or replaces a command policy; the server checks everything again. */
function CommandPolicyEditor({ org, policy, labels, onDone }: { org: string; policy: CommandPolicy | undefined; labels: Labels; onDone: () => void }) {
  const t = useT();
  const save = useSaveCommandPolicy(org);
  const del = useDeleteCommandPolicy(org);
  const [name, setName] = useState(policy?.name ?? '');
  const [description, setDescription] = useState(policy?.description ?? '');
  const [priority, setPriority] = useState(String(policy?.priority ?? 100));
  const [action, setAction] = useState<CommandPolicyAction>(policy?.action ?? 'deny');
  const [match, setMatch] = useState<CommandPolicyMatch>(policy?.match ?? 'exact');
  const [patterns, setPatterns] = useState((policy?.patterns ?? []).join('\n'));
  const [ignoreCase, setIgnoreCase] = useState(policy?.ignore_case ?? true);
  const [active, setActive] = useState((policy?.status ?? 'active') === 'active');
  const [protocols, setProtocols] = useState((policy?.protocols ?? []).join(' '));
  const [users, setUsers] = useState<string[]>(policy?.subjects.users ?? []);
  const [groups, setGroups] = useState<string[]>(policy?.subjects.groups ?? []);
  const [nodes, setNodes] = useState<string[]>(policy?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(policy?.targets.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(policy?.targets.accounts ?? []);
  const [reviewUsers, setReviewUsers] = useState<string[]>(policy?.review?.users ?? []);
  const [reviewGroups, setReviewGroups] = useState<string[]>(policy?.review?.groups ?? []);
  const [reviewMinutes, setReviewMinutes] = useState(String(policy?.review?.minutes ?? 5));
  const [pendingAccount, setPendingAccount] = useState<string | undefined>();
  const [confirming, setConfirming] = useState(false);
  const busy = save.isPending || del.isPending;
  const list = splitPatterns(patterns);
  const prio = Number(priority);
  const review = action === 'review';
  const minutes = Number(reviewMinutes);
  const reviewValid =
    !review || (reviewUsers.length + reviewGroups.length > 0 && reviewUsers.length <= 50 && reviewGroups.length <= 50 && Number.isInteger(minutes) && minutes >= 1 && minutes <= 30);
  const valid = list.length > 0 && list.length <= 50 && Number.isInteger(prio) && prio >= 1 && prio <= 1000 && reviewValid;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!valid) return;
    del.reset();
    const body: CommandPolicyInput = {
      name: name.trim(),
      description,
      priority: prio,
      action,
      match,
      patterns: list,
      ignore_case: ignoreCase,
      status: active ? 'active' : 'disabled',
      // A review holds SSH commands only: the gateway that can hold them.
      protocols: review ? ['ssh'] : splitList(protocols.toLowerCase()),
      subjects: { users, groups },
      targets: { nodes, assets, accounts },
      ...(review ? { review: { users: reviewUsers, groups: reviewGroups, minutes } } : {}),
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
  const title = policy ? t('cpol.editTitle', { name: policy.name }) : t('cpol.new');

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
        {policy && <span className="d"> · v{policy.version}</span>}
      </div>
      <label htmlFor="cpol-name" className="d">
        {t('policies.name')}
      </label>
      <input id="cpol-name" className="box" required maxLength={128} autoFocus spellCheck={false} value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="cpol-desc" className="d">
        {t('policies.description')}
      </label>
      <input id="cpol-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <span className="d">{t('cpol.action')}</span>
      <span className="tabs" role="radiogroup" aria-label={t('cpol.action')}>
        {COMMAND_ACTIONS.map((v) => (
          <button key={v} type="button" role="radio" aria-checked={action === v} className={`tab${action === v ? ' on' : ''}`} onClick={() => { setAction(v); }}>
            {t(`cpol.action.${v}`)}
          </button>
        ))}
      </span>
      <p className="full f">{t(`cpol.actionNote.${action}`)}</p>
      <label htmlFor="cpol-prio" className="d">
        {t('cpol.priority')}
      </label>
      <span>
        <input id="cpol-prio" className="box hm" type="number" min={1} max={1000} required value={priority} onChange={(e) => { setPriority(e.target.value); }} />
        <span className="f"> {t('cpol.priorityHint')}</span>
      </span>
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('policies.active')}
      </label>

      <div className="full sec">
        <b>{t('cpol.commands')}</b>
      </div>
      <span className="d">{t('cpol.match')}</span>
      <span className="tabs" role="radiogroup" aria-label={t('cpol.match')}>
        {COMMAND_MATCHES.map((v) => (
          <button key={v} type="button" role="radio" aria-checked={match === v} className={`tab${match === v ? ' on' : ''}`} onClick={() => { setMatch(v); }}>
            {t(`cpol.match.${v}`)}
          </button>
        ))}
      </span>
      <label htmlFor="cpol-patterns" className="d">
        {t('cpol.patterns')}
      </label>
      <textarea
        id="cpol-patterns"
        className="box mono"
        rows={4}
        required
        spellCheck={false}
        placeholder={match === 'regex' ? '^rm\\s+-rf\\s+/' : 'reboot'}
        value={patterns}
        onChange={(e) => { setPatterns(e.target.value); }}
      />
      <p className="full f">{t(`cpol.matchNote.${match}`)}</p>
      <span />
      <label className="check">
        <input type="checkbox" checked={ignoreCase} onChange={(e) => { setIgnoreCase(e.target.checked); }} />
        {t('cpol.ignoreCase')}
      </label>
      <label htmlFor="cpol-proto" className="d">
        {t('policies.protocols')}
      </label>
      {review ? (
        <span id="cpol-proto" className="f">
          ssh · {t('cpol.reviewSSH')}
        </span>
      ) : (
        <input id="cpol-proto" className="box" spellCheck={false} placeholder={t('cpol.protocolsHint')} value={protocols} onChange={(e) => { setProtocols(e.target.value); }} />
      )}

      {review && (
        <>
          <div className="full sec">
            <b>{t('cpol.reviewers')}</b> <span className="f">{t('cpol.reviewersNote')}</span>
          </div>
          <Picker id="cpol-rusers" label={t('cpol.reviewUsers')} options={labels.users} value={reviewUsers} onChange={setReviewUsers} labelOf={labels.label} />
          <Picker id="cpol-rgroups" label={t('cpol.reviewGroups')} options={labels.groups} value={reviewGroups} onChange={setReviewGroups} labelOf={labels.label} />
          <label htmlFor="cpol-rmin" className="d">
            {t('cpol.reviewMinutes')}
          </label>
          <span>
            <input id="cpol-rmin" className="box hm" type="number" min={1} max={30} required value={reviewMinutes} onChange={(e) => { setReviewMinutes(e.target.value); }} />
            <span className="f"> {t('cpol.reviewMinutesHint')}</span>
          </span>
          {reviewUsers.length + reviewGroups.length === 0 && <p className="full f bad">{t('cpol.reviewNone')}</p>}
        </>
      )}

      <div className="full sec">
        <b>{t('policies.who')}</b> <span className="f">{t('cpol.whoNote')}</span>
      </div>
      <Picker id="cpol-users" label={t('policies.users')} options={labels.users} value={users} onChange={setUsers} labelOf={labels.label} />
      <Picker id="cpol-groups" label={t('policies.groups')} options={labels.groups} value={groups} onChange={setGroups} labelOf={labels.label} />

      <div className="full sec">
        <b>{t('policies.what')}</b> <span className="f">{t('cpol.whatNote')}</span>
      </div>
      <Picker id="cpol-nodes" label={t('policies.nodes')} options={labels.nodes} value={nodes} onChange={setNodes} labelOf={labels.label} />
      <Picker id="cpol-assets" label={t('policies.assets')} options={labels.assets} value={assets} onChange={setAssets} labelOf={labels.label} />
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
      <AccountSelect org={org} idPrefix="cpol-acc" assets={labels.assets} onPick={(a) => { setPendingAccount(a?.id); }} pickLabel={t('policies.accountOn')} />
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

/** Asks the server what the gateway would do with one command. */
function CommandSimulator({ org, labels, stamp }: { org: string; labels: Labels; stamp: unknown }) {
  const t = useT();
  const sim = useSimulateCommand(org);
  const { reset } = sim;
  useEffect(() => {
    reset();
  }, [stamp, reset]);
  const [command, setCommand] = useState('');
  const [protocol, setProtocol] = useState<string>('ssh');
  const [user, setUser] = useState('');
  const [account, setAccount] = useState<string | undefined>();
  const [disabled, setDisabled] = useState(false);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!command.trim()) return;
    sim.mutate({
      command,
      protocol,
      include_disabled: disabled,
      ...(user ? { user_id: user } : {}),
      ...(account ? { account_id: account } : {}),
    });
  };
  const d = sim.data;
  return (
    <form onSubmit={submit} aria-label={t('cpol.simulate')} className="form">
      <div className="full sec">
        <b>{t('cpol.simulate')}</b>
      </div>
      <label htmlFor="csim-cmd" className="d">
        {t('cmd.command')}
      </label>
      <textarea id="csim-cmd" className="box mono" rows={2} required maxLength={4096} spellCheck={false} value={command} onChange={(e) => { setCommand(e.target.value); sim.reset(); }} />
      <label htmlFor="csim-proto" className="d">
        {t('policies.protocol')}
      </label>
      <select id="csim-proto" className="box" value={protocol} onChange={(e) => { setProtocol(e.target.value); sim.reset(); }}>
        {COMMAND_PROTOCOLS.map((p) => (
          <option key={p} value={p}>
            {p}
          </option>
        ))}
      </select>
      <label htmlFor="csim-user" className="d">
        {t('policies.user')}
      </label>
      <Combo id="csim-user" label={t('policies.user')} options={labels.users} value={user} placeholder={t('cpol.anyone')} onPick={(v) => { setUser(v); sim.reset(); }} />
      <AccountSelect org={org} idPrefix="csim" assets={labels.assets} onPick={(a) => { setAccount(a?.id); sim.reset(); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={disabled} onChange={(e) => { setDisabled(e.target.checked); sim.reset(); }} />
        {t('cpol.includeDisabled')}
      </label>
      {sim.isError && (
        <div className="full">
          <ErrorLine error={sim.error} />
        </div>
      )}
      {d && (
        <div role="status" className="full">
          <p className={`callout ${d.decision === 'deny' ? 'bad' : d.decision === 'alert' || d.decision === 'review' ? '' : 'go'}`}>
            <b>{t(`cpol.decision.${d.decision}`)}</b>
          </p>
          {d.matches.length > 0 && (
            <ul>
              {d.matches.map((m) => (
                <li key={m.policy_id}>
                  <span className={`st ${ACTION_CLASS[m.action]}`}>{t(`cpol.action.${m.action}`)}</span> <b>{m.name}</b> <span className="d">#{m.priority}</span>{' '}
                  <code>{m.pattern}</code>
                  {m.decides && <span className="tag">{t('cpol.decides')}</span>}
                  {m.status !== 'active' && <span className="tag">{t('cpol.disabled')}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={sim.isPending || !command.trim()}>
          {t('policies.simulateRun')} ↵
        </button>
      </div>
    </form>
  );
}

export function CommandPoliciesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const install = permissions.has('installation:organizations:write');
  const canWrite = permissions.has('policies:write') || install;
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const [q, setQ] = useState('');
  const policies = useCommandPolicies(orgId, q.trim());
  const items = useMemo(() => policies.data?.items ?? [], [policies.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((p) => p.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  const [editing, setEditing] = useState<string | null>(null);
  const editingPolicy = editing && editing !== 'new' ? items.find((p) => p.id === editing) : undefined;
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);
  const count = (a: CommandPolicyAction) => items.filter((p) => p.action === a && p.status === 'active').length;

  return (
    <>
      <div className="head">
        <h1>{t('cpol.title')}</h1>
        <span className="d">{t('cpol.subtitle', { deny: count('deny'), alert: count('alert'), allow: count('allow') })}</span>
        {canWrite && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('cpol.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{t('cpol.rule')}</p>
      </div>
      {editing !== null && (editing === 'new' || editingPolicy) && (
        <div className="pn">
          <CommandPolicyEditor key={editing} org={orgId} policy={editingPolicy} labels={labels} onDone={() => { setEditing(null); }} />
        </div>
      )}
      <div className="pad">
        <input className="box" type="search" aria-label={t('cpol.search')} placeholder={t('cpol.search')} maxLength={200} value={q} onChange={(e) => { setQ(e.target.value); }} />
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
                <th>{t('cpol.action')}</th>
                <th>{t('policies.name')}</th>
                <th>{t('cpol.patterns')}</th>
                <th>{t('policies.who')}</th>
                <th>{t('policies.what')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    {q.trim() ? t('cpol.noMatch') : t('cpol.none')}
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
                    <span className={`st ${ACTION_CLASS[p.action]}`}>{t(`cpol.action.${p.action}`)}</span>
                  </td>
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
                    <span className="d">{t(`cpol.match.${p.match}`)}</span>{' '}
                    {p.patterns.slice(0, 3).map((x, i) => (
                      <Fragment key={x}>
                        {i > 0 && ', '}
                        <code>{x}</code>
                      </Fragment>
                    ))}
                    {p.patterns.length > 3 && <span className="d"> +{p.patterns.length - 3}</span>}
                    {p.protocols.length > 0 && <div className="f">{p.protocols.join(' ')}</div>}
                  </td>
                  <td>{[...list(p.subjects.users), ...list(p.subjects.groups).map((g) => `@${g}`)].join(', ') || <span className="f">{t(p.everyone ? 'cpol.everyone' : 'cpol.nobody')}</span>}</td>
                  <td className="tag">
                    {[...list(p.targets.nodes).map((n) => `${n}/`), ...list(p.targets.assets), ...list(p.targets.accounts)].join(', ') || (
                      <span className="f">{t('cpol.everywhere')}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {policies.data?.next_cursor && <p className="f pad">{t('cpol.more')}</p>}
        </div>
      )}
      <div className="pn pad-top">
        <CommandSimulator org={orgId} labels={labels} stamp={policies.data} />
      </div>
    </>
  );
}
