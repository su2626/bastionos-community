// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import {
  accountsUnder,
  createRun,
  initialTargets,
  MAX_COMMAND,
  MAX_TARGETS,
  startRun,
  tally,
  useAdhocRun,
  useAdhocRuns,
  validCommand,
  type AdhocRun,
  type AdhocTarget,
  type Runner,
  type TargetRun,
  type TargetState,
} from '../lib/adhoc';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { notMember, treeRows, useMyTargets, type MyTargets } from '../lib/targets';

type T = ReturnType<typeof useT>;

/** How a refusal decided when the run was created reads. */
function refusal(t: T, reason: string, policy?: string): string {
  if (reason === 'command_policy') return t('adhoc.refusedPolicy', { policy: policy ?? '' });
  if (reason === 'action_not_allowed') return t('adhoc.refusedAction');
  return t('adhoc.refusedAccess');
}

/** A target's state in a word or two, and whether it went well. */
function stateLabel(t: T, s: TargetState): { text: string; tone: 'ok' | 'bad' | 'warn' | '' } {
  switch (s.kind) {
    case 'refused':
      return { text: refusal(t, s.reason, s.policy), tone: 'bad' };
    case 'waiting':
      return { text: t('adhoc.waiting'), tone: '' };
    case 'running':
      return { text: t('adhoc.running'), tone: 'warn' };
    case 'done':
      if (s.status === undefined) return { text: t('adhoc.ended', { reason: s.reason }), tone: 'bad' };
      return { text: t('adhoc.exit', { n: s.status }), tone: s.status === 0 ? 'ok' : 'bad' };
    case 'error':
      return { text: s.code === 'COMMAND_REFUSED' ? (s.message ?? t('adhoc.refusedAccess')) : t('adhoc.error', { code: s.code }), tone: 'bad' };
    case 'skipped':
      return { text: t('adhoc.skipped'), tone: 'warn' };
    case 'stopped':
      return { text: t('adhoc.stopped'), tone: 'warn' };
  }
}

/** The accounts to run on: a tree of folders and assets, searched, with the accounts of each asset to tick. */
function Picker({ targets, selected, onChange }: { targets: MyTargets; selected: ReadonlySet<string>; onChange: (s: Set<string>) => void }) {
  const t = useT();
  const [q, setQ] = useState('');
  const [closed, setClosed] = useState<ReadonlySet<string>>(new Set());
  const rows = useMemo(() => treeRows(targets, q, closed), [targets, q, closed]);
  const usable = (accounts: MyTargets['assets'][number]['accounts']) => accounts.filter((c) => c.actions.includes('connect'));
  const add = (ids: string[]) => {
    const next = new Set(selected);
    for (const id of ids) {
      if (next.size >= MAX_TARGETS) break;
      next.add(id);
    }
    onChange(next);
  };
  const remove = (ids: string[]) => {
    const next = new Set(selected);
    for (const id of ids) next.delete(id);
    onChange(next);
  };
  const toggleAll = (ids: string[]) => {
    if (ids.length > 0 && ids.every((id) => selected.has(id))) remove(ids);
    else add(ids);
  };
  const shown = accountsUnder(targets, '', q);
  return (
    <section className="adhoc-pick" aria-label={t('adhoc.targets')}>
      <div className="adhoc-tools">
        <input className="box" value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('acc.filter')} aria-label={t('acc.filterLabel')} maxLength={200} />
        <button type="button" className="btn" disabled={shown.length === 0} onClick={() => { add(shown); }}>
          {t('adhoc.selectShown', { n: shown.length })}
        </button>
        <button type="button" className="btn" disabled={selected.size === 0} onClick={() => { onChange(new Set()); }}>
          {t('adhoc.clear')}
        </button>
        <span className="d" role="status">
          {t('adhoc.selected', { n: selected.size, max: MAX_TARGETS })}
        </span>
      </div>
      <div className="adhoc-tree">
        {rows.length === 0 && <p className="d">{t('assets.noMatch')}</p>}
        {rows.map((r) => {
          const indent = { paddingLeft: `${String(r.depth * 16)}px` };
          if (r.kind === 'node') {
            const ids = accountsUnder(targets, r.id, q);
            const all = ids.length > 0 && ids.every((id) => selected.has(id));
            return (
              <div className="adhoc-row node" key={`n-${r.id}`} style={indent}>
                <button
                  type="button"
                  className="x"
                  aria-expanded={r.open}
                  onClick={() => {
                    const next = new Set(closed);
                    if (r.open) next.add(r.id);
                    else next.delete(r.id);
                    setClosed(next);
                  }}
                >
                  {r.open ? '▾' : '▸'} {r.name} <span className="d">({r.count})</span>
                </button>
                <label className="d">
                  <input type="checkbox" checked={all} disabled={ids.length === 0} onChange={() => { toggleAll(ids); }} aria-label={t('adhoc.selectFolder', { folder: r.name })} />
                  {t('adhoc.all')}
                </label>
              </div>
            );
          }
          const accounts = usable(r.asset.accounts);
          return (
            <div className="adhoc-row" key={`a-${r.id}`} style={indent}>
              <span className="b">{r.asset.name}</span>
              <span className="d">{r.asset.address}</span>
              {accounts.length === 0 ? (
                <span className="f">{t('acc.filesOnly')}</span>
              ) : (
                accounts.map((c) => (
                  <label key={c.id} className="adhoc-acc">
                    <input
                      type="checkbox"
                      checked={selected.has(c.id)}
                      onChange={() => { if (selected.has(c.id)) remove([c.id]); else add([c.id]); }}
                      aria-label={`${c.username}@${r.asset.name}`}
                    />
                    {c.username}
                  </label>
                ))
              )}
            </div>
          );
        })}
      </div>
      {targets.truncated && <p className="f">{t('trm.truncated')}</p>}
    </section>
  );
}

/** One target's result: its state, then its output. */
function Result({ target, admin }: { target: TargetRun; admin: boolean }) {
  const t = useT();
  const label = stateLabel(t, target.state);
  const connection = 'connection' in target.state ? target.state.connection : undefined;
  return (
    <details className="adhoc-result" open={target.output !== '' || target.state.kind === 'error'}>
      <summary>
        <span className={`adhoc-state ${label.tone}`}>{label.text}</span> <b>{`${target.username}@${target.asset}`}</b>
        {admin && connection && (
          <>
            {' '}
            <Link className="d" to={`/admin/sessions/${connection}/commands`}>
              {t('adhoc.session')}
            </Link>
          </>
        )}
      </summary>
      {target.output !== '' && <pre className="adhoc-out">{target.output}</pre>}
      {target.truncated && <p className="f">{t('adhoc.truncated')}</p>}
    </details>
  );
}

/** The run being sent from this page: each target's state and output, live. */
function Live({ org, run, admin, onEnd }: { org: string; run: AdhocRun; admin: boolean; onEnd: () => void }) {
  const t = useT();
  const [targets, setTargets] = useState<TargetRun[]>(() => initialTargets(run));
  const [running, setRunning] = useState(true);
  const [only, setOnly] = useState<'all' | 'failed'>('all');
  const runner = useRef<Runner | null>(null);
  const endRef = useRef(onEnd);
  useEffect(() => {
    endRef.current = onEnd;
  });
  useEffect(() => {
    const index = new Map((run.targets ?? []).map((x, i) => [x.account_id, i]));
    const r = startRun(org, run, (account, change) => {
      const i = index.get(account);
      if (i === undefined) return;
      setTargets((ts) => ts.map((x, j) => (j === i ? change(x) : x)));
    });
    runner.current = r;
    void r.done.then(() => {
      setRunning(false);
      endRef.current();
    });
    return () => { r.stop(); };
  }, [org, run]);
  const n = tally(targets);
  const list = only === 'failed' ? targets.filter((x) => !(x.state.kind === 'done' && x.state.status === 0)) : targets;
  return (
    <section className="adhoc-live" aria-label={t('adhoc.results')}>
      <div className="adhoc-tools">
        <code className="wrap-any">{run.command}</code>
        {running && (
          <button type="button" className="btn" onClick={() => { runner.current?.stop(); }}>
            {t('adhoc.stop')}
          </button>
        )}
      </div>
      <p role="status" className="adhoc-tally">
        {t('adhoc.tally', { ok: n.ok, failed: n.failed, refused: n.refused, pending: n.pending })}
      </p>
      <div className="seg-tabs" role="tablist" aria-label={t('adhoc.show')}>
        <button type="button" role="tab" className="seg" aria-selected={only === 'all'} onClick={() => { setOnly('all'); }}>
          {t('adhoc.showAll')}
        </button>
        <button type="button" role="tab" className="seg" aria-selected={only === 'failed'} onClick={() => { setOnly('failed'); }}>
          {t('adhoc.showFailed')}
        </button>
      </div>
      {list.map((x) => (
        <Result key={x.account} target={x} admin={admin} />
      ))}
    </section>
  );
}

/** A past run as the control plane recorded it: each target's outcome, without its output. */
function Past({ org, id, admin, onClose }: { org: string; id: string; admin: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const run = useAdhocRun(org, id);
  const outcome = (x: AdhocTarget): TargetState => {
    if (x.refused) return { kind: 'refused', reason: x.refused, policy: x.policy_name };
    if (!x.connection_id) return { kind: 'waiting' };
    if (x.status === 'authorized' || x.status === 'active') return { kind: 'running', connection: x.connection_id };
    return { kind: 'done', status: x.exit_status, reason: x.reason ?? '', connection: x.connection_id };
  };
  return (
    <section className="adhoc-past pad" aria-label={t('adhoc.past')}>
      <div className="adhoc-tools">
        <b>{t('adhoc.past')}</b>
        <button type="button" className="btn" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
      {run.isPending ? (
        <Loading />
      ) : run.isError ? (
        <ErrorLine error={run.error} />
      ) : (
        <>
          <p>
            <code className="wrap-any">{run.data.command}</code> <span className="d">{`${run.data.username} · ${fmt.dateTime(run.data.created_at)}`}</span>
          </p>
          <p className="f">{t('adhoc.pastHint')}</p>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('db.account')}</th>
                  <th>{t('adhoc.outcome')}</th>
                  {admin && <th aria-label={t('adhoc.session')} />}
                </tr>
              </thead>
              <tbody>
                {(run.data.targets ?? []).map((x) => {
                  const s = stateLabel(t, outcome(x));
                  return (
                    <tr key={x.account_id}>
                      <td className="b">{`${x.account_username}@${x.asset_name}`}</td>
                      <td>
                        <span className={`adhoc-state ${s.tone}`}>{s.text}</span>
                      </td>
                      {admin && <td>{x.connection_id && <Link to={`/admin/sessions/${x.connection_id}/commands`}>{t('adhoc.session')}</Link>}</td>}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

/** The runs the user may read: their own, or all with sessions:read. */
function History({ org, onOpen }: { org: string; onOpen: (id: string) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const [cursors, setCursors] = useState<string[]>(['']);
  const runs = useAdhocRuns(org, cursors.at(-1) ?? '');
  return (
    <section aria-label={t('adhoc.history')}>
      <h2 className="sec pad pad-top">{t('adhoc.history')}</h2>
      {runs.isPending ? (
        <Loading />
      ) : runs.isError ? (
        <div className="pad">
          <ErrorLine error={runs.error} />
        </div>
      ) : runs.data.items.length === 0 ? (
        <p className="d pad">{t('adhoc.noRuns')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('adhoc.when')}</th>
                <th>{t('adhoc.who')}</th>
                <th>{t('adhoc.command')}</th>
                <th className="num">{t('adhoc.count')}</th>
                <th className="num">{t('adhoc.refused')}</th>
                <th aria-label={t('acc.actions')} />
              </tr>
            </thead>
            <tbody>
              {runs.data.items.map((r) => (
                <tr key={r.id}>
                  <td className="d">{fmt.dateTime(r.created_at)}</td>
                  <td>{r.username}</td>
                  <td>
                    <code className="wrap-any">{r.command}</code>
                  </td>
                  <td className="num">{r.targets_total}</td>
                  <td className="num">{r.targets_refused}</td>
                  <td className="num">
                    <button type="button" className="btn" onClick={() => { onOpen(r.id); }} aria-label={t('adhoc.openRun', { command: r.command })}>
                      {t('adhoc.open')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="pad adhoc-tools">
        {cursors.length > 1 && (
          <button type="button" className="btn" onClick={() => { setCursors(cursors.slice(0, -1)); }}>
            {t('adhoc.newer')}
          </button>
        )}
        {runs.data?.next_cursor && (
          <button type="button" className="btn" onClick={() => { setCursors([...cursors, runs.data.next_cursor ?? '']); }}>
            {t('adhoc.older')}
          </button>
        )}
      </div>
    </section>
  );
}

/** What to run, and where. */
function Composer({
  org,
  targets,
  selected,
  setSelected,
  command,
  setCommand,
  onRun,
}: {
  org: string;
  targets: MyTargets;
  selected: Set<string>;
  setSelected: (s: Set<string>) => void;
  command: string;
  setCommand: (s: string) => void;
  onRun: (r: AdhocRun) => void;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const ok = validCommand(command) && selected.size > 0;
  return (
    <>
      <Picker targets={targets} selected={selected} onChange={setSelected} />
      <form
        className="adhoc-cmd"
        onSubmit={(e) => {
          e.preventDefault();
          if (!ok || busy) return;
          setBusy(true);
          setError(null);
          createRun(org, command, [...selected]).then(
            (r) => {
              setBusy(false);
              void queryClient.invalidateQueries({ queryKey: ['adhoc-runs', org] });
              onRun(r);
            },
            (e: unknown) => {
              setBusy(false);
              setError(e);
            },
          );
        }}
      >
        <label className="field">
          <span className="d">{t('adhoc.command')}</span>
          <textarea
            className="box mono"
            rows={3}
            value={command}
            maxLength={MAX_COMMAND}
            spellCheck={false}
            onChange={(e) => { setCommand(e.target.value); }}
            placeholder="uptime"
          />
        </label>
        <p className="f">{t('adhoc.commandHint')}</p>
        {error !== null && <ErrorLine error={error} />}
        <div className="actions">
          <button type="submit" className="btn pri" disabled={!ok || busy}>
            {t('adhoc.run', { n: selected.size })}
          </button>
        </div>
      </form>
    </>
  );
}

/**
 * Ad hoc commands (ADR-0035): one command on several SSH accounts at once,
 * each target decided, recorded and checked against the command policies
 * like any connection, with each one's output and exit status; then the
 * history of the runs.
 */
export function AdhocPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const queryClient = useQueryClient();
  const admin = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const targets = useMyTargets(org?.id ?? '');
  const [run, setRun] = useState<AdhocRun | null>(null);
  const [past, setPast] = useState('');
  // Kept for the next run: the same targets, or the same command elsewhere.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [command, setCommand] = useState('');
  return (
    <div className="adhoc">
      <div className="head">
        <h1>{t('adhoc.title')}</h1>
        <span className="d">{t('adhoc.hint')}</span>
      </div>
      {!org ? (
        <p className="d pad">{t('home.noOrg')}</p>
      ) : targets.isError ? (
        <div className="pad">{notMember(targets.error) ? <p className="d">{t('acc.notMember')}</p> : <ErrorLine error={targets.error} />}</div>
      ) : targets.data === undefined ? (
        <Loading />
      ) : (
        <>
          {run ? (
            <div className="pad">
              <Live
                key={run.id}
                org={org.id}
                run={run}
                admin={admin}
                onEnd={() => { void queryClient.invalidateQueries({ queryKey: ['adhoc-runs', org.id] }); }}
              />
              <div className="actions">
                <button type="button" className="btn" onClick={() => { setRun(null); }}>
                  {t('adhoc.again')}
                </button>
              </div>
            </div>
          ) : (
            <div className="pad">
              <Composer
                org={org.id}
                targets={targets.data}
                selected={selected}
                setSelected={setSelected}
                command={command}
                setCommand={setCommand}
                onRun={setRun}
              />
            </div>
          )}
          {past && <Past org={org.id} id={past} admin={admin} onClose={() => { setPast(''); }} />}
          <History key={`h-${org.id}`} org={org.id} onOpen={setPast} />
        </>
      )}
    </div>
  );
}
