// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { CopyButton } from '../components/ui';
import { downloadFile } from '../lib/download';
import { Watermark } from '../components/Watermark';
import { protocolName } from '../lib/databases';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { refusalKey } from '../lib/terminal';
import { asTSV, remember, statementAt, type Result } from '../lib/workbench';
import { useWorkbench, type SessionState } from '../lib/useWorkbench';
import { isEngine } from '../lib/catalog';
import { SchemaBrowser } from '../components/SchemaBrowser';

/** What the last query gave. */
type Outcome =
  | { kind: 'running'; id: number; sql: string; since: number }
  | { kind: 'done'; sql: string; results: Result[]; elapsed: number; omitted: number }
  | { kind: 'failed'; sql: string; code: string; message: string; elapsed: number };

/** Where the export of a query's rows is. */
type QueryExport =
  | { kind: 'running'; id: number }
  | { kind: 'done'; name: string; bytes: number; sha256: string }
  | { kind: 'failed'; message: string };

/** The two ways to work: the editor, or the database's tree and tables. */
export type Mode = 'cli' | 'gui';

const modeKey = (asset: string, account: string) => `bastion.wb.mode.${account}@${asset}`;

/** The mode last chosen for account@asset, in this browser. */
function savedMode(asset: string, account: string): Mode | null {
  try {
    const m = localStorage.getItem(modeKey(asset, account));
    return m === 'cli' || m === 'gui' ? m : null;
  } catch {
    return null;
  }
}

function saveMode(asset: string, account: string, m: Mode) {
  try {
    localStorage.setItem(modeKey(asset, account), m);
  } catch {
    // The choice is only a convenience.
  }
}

const CLOSED: Record<string, Key> = {
  session_ended: 'wb.closed.ended',
  connection_lost: 'wb.closed.lost',
};

/** One result: what the statement did, and its rows as a grid. */
function ResultView({ r, n, many }: { r: Result; n: number; many: boolean }) {
  const t = useT();
  const shown = r.rows.length;
  return (
    <section className="wb-result" aria-label={t('wb.resultN', { n })}>
      <div className="wb-result-head">
        {many && <b>{t('wb.resultN', { n })}</b>}
        {r.tag && <code>{r.tag}</code>}
        {r.columns.length > 0 && (
          <span className="d">
            {r.truncated ? t('wb.rowsOf', { shown, total: r.row_count }) : t('wb.rows', { n: r.row_count })}
          </span>
        )}
        {r.clipped && <span className="f">{t('wb.clipped')}</span>}
        {(r.masked?.length ?? 0) > 0 && <span className="f">{t('wb.maskedColumns', { n: r.masked?.length ?? 0 })}</span>}
        <span className="r" />
        {r.columns.length > 0 && <CopyButton text={asTSV(r)} label={t('wb.copyResult', { n })} />}
      </div>
      {r.columns.length > 0 && (
        <div className="wb-grid">
          <table>
            <thead>
              <tr>
                <th className="num" aria-label={t('wb.rowNumber')}>#</th>
                {r.columns.map((c, i) => (
                  <th key={i}>
                    {c}
                    {r.masked?.includes(i) && <span className="tag wb-masked">{t('wb.masked')}</span>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {r.rows.map((row, i) => (
                <tr key={i}>
                  <td className="num f">{i + 1}</td>
                  {row.map((v, j) => (
                    <td key={j} className={v === null ? 'wb-null' : undefined}>
                      {v ?? 'NULL'}
                    </td>
                  ))}
                </tr>
              ))}
              {shown === 0 && (
                <tr>
                  <td className="empty" colSpan={r.columns.length + 1}>
                    {t('wb.noRows')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/**
 * The SQL workbench (ADR-0073): an editor, the results of the last query
 * and the queries of this page, for one database account. Every statement
 * goes through the database gateway, its command policies and its records.
 */
export function WorkbenchPage() {
  const t = useT();
  const { org } = useSession();
  const [params] = useSearchParams();
  const asset = params.get('asset') ?? '';
  const account = params.get('account') ?? '';
  const m = params.get('mode');
  if (!org || !asset || !account) {
    return (
      <div className="pad">
        <p className="d">{t('wb.badLink')}</p>
        <Link to="/databases">{t('db.title')}</Link>
      </div>
    );
  }
  return (
    <Workbench
      org={org.id}
      asset={asset}
      account={account}
      oracle={params.get('protocol') === 'oracle'}
      database={params.get('database') ?? ''}
      {...(m === 'gui' || m === 'cli' ? { mode: m } : {})}
    />
  );
}

/**
 * The workbench on account@asset: in a browser tab of its own, or in a tab
 * of the terminal space, which follows its state (onState) and adds its
 * own buttons at the end of the bar (extra).
 */
export function Workbench({
  org,
  asset,
  account,
  oracle,
  database: first = '',
  mode: asked,
  onState,
  extra,
}: {
  org: string;
  asset: string;
  account: string;
  /** Oracle's database is a service name, which it needs (ADR-0088). */
  oracle: boolean;
  database?: string;
  mode?: Mode;
  onState?: (s: SessionState) => void;
  extra?: ReactNode;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const { session } = useSession();
  const [database, setDatabase] = useState(first);
  const [opened, setOpened] = useState(database);
  const [attempt, setAttempt] = useState(0);
  const [sql, setSQL] = useState('');
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [history, setHistory] = useState<string[]>([]);
  const [exported, setExported] = useState<QueryExport | null>(null);
  const [mode, setMode] = useState<Mode>(() => asked ?? savedMode(asset, account) ?? 'cli');
  const editorRef = useRef<HTMLTextAreaElement>(null);
  const username = session.user.username;
  const { state, run: send, exportTables, cancel: cancelQuery } = useWorkbench(org, asset, account, opened, attempt, username);
  const follow = useRef(onState);
  useEffect(() => {
    follow.current = onState;
  });
  useEffect(() => {
    follow.current?.(state);
  }, [state]);

  useEffect(() => {
    if (state.kind === 'open' && mode === 'cli') editorRef.current?.focus();
  }, [state.kind, mode]);

  const open = state.kind === 'open';
  const running = outcome?.kind === 'running';
  const run = () => {
    const el = editorRef.current;
    const statement = statementAt(sql, el?.selectionStart ?? 0, el?.selectionEnd ?? 0);
    if (!open || running || statement === '') return;
    const { id, answer } = send(statement);
    setOutcome({ kind: 'running', id, sql: statement, since: Date.now() });
    setExported(null);
    setHistory((h) => remember(h, statement));
    void answer.then((a) => {
      // A query of a closed session is gone with it.
      if (a.kind === 'failed' && a.code === 'CLOSED') {
        setOutcome((o) => (o?.kind === 'running' && o.id === id ? null : o));
        return;
      }
      setOutcome((o) =>
        o?.kind === 'running' && o.id === id
          ? a.kind === 'done'
            ? { kind: 'done', sql: o.sql, results: a.results, elapsed: a.elapsed, omitted: a.omitted }
            : { kind: 'failed', sql: o.sql, code: a.code, message: a.message, elapsed: a.elapsed }
          : o,
      );
    });
  };
  const cancel = () => {
    if (outcome?.kind === 'running') cancelQuery(outcome.id);
  };
  const exporting = exported?.kind === 'running';
  // All the rows of the last query, through the gateway, which decides
  // whether the access includes exports (ADR-0093).
  const exportQuery = (statement: string) => {
    if (!open || running || exporting) return;
    const { id, answer } = exportTables({ format: 'csv', sql: statement, ...(opened.trim() ? { database: opened.trim() } : {}) });
    setExported({ kind: 'running', id });
    void answer.then((a) => {
      if (a.kind === 'failed') {
        if (a.code === 'CLOSED') {
          setExported(null);
          return;
        }
        const message =
          a.code === 'EXPORT_DENIED'
            ? t('wbg.exportDenied')
            : a.code === 'EXPORT_TOO_LARGE'
              ? t('wbg.exportTooLarge')
              : a.code === 'CANCELLED'
                ? t('wb.cancelled')
                : a.message || a.code;
        setExported({ kind: 'failed', message });
        return;
      }
      downloadFile(a.file, a.name);
      setExported({ kind: 'done', name: a.name, bytes: a.bytes, sha256: a.sha256 });
    });
  };
  const choose = (m: Mode) => {
    setMode(m);
    saveMode(asset, account, m);
  };
  const engine = open && isEngine(state.protocol) ? state.protocol : null;
  const reopen = () => {
    setOutcome((o) => (o?.kind === 'running' ? null : o));
    setOpened(database);
    setAttempt(attempt + 1);
  };
  const status =
    state.kind === 'connecting'
      ? t('wb.connecting')
      : state.kind === 'open'
        ? t('wb.open', { protocol: protocolName(state.protocol) })
        : state.kind === 'closed'
          ? t(CLOSED[state.reason] ?? 'wb.closed.ended')
          : state.code === 'NOT_SQL'
            ? t('wb.notSQL')
            : state.code === 'REFUSED'
              ? t('wb.refused', { message: state.message ?? '' })
              : t(refusalKey(state.code));

  return (
    <div className="wb">
      <div className="desk-bar wb-bar" role="toolbar" aria-label={t('wb.tools')}>
        <b>{`${account}@${asset}`}</b>
        <label className="wb-base">
          <span className="d">{t('wb.database')}</span>
          <input
            className="box"
            value={database}
            maxLength={128}
            placeholder={t(oracle ? 'wb.serviceName' : 'wb.defaultDatabase')}
            onChange={(e) => { setDatabase(e.target.value); }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') reopen();
            }}
          />
        </label>
        <span className={state.kind === 'refused' ? 'bad' : 'd'} role="status">
          {status}
        </span>
        <span className="r" />
        <span className="tabs" role="tablist" aria-label={t('wbg.mode')}>
          <button type="button" role="tab" aria-selected={mode === 'cli'} className={mode === 'cli' ? 'btn pri' : 'btn'} onClick={() => { choose('cli'); }}>
            {t('wbg.cli')}
          </button>
          <button type="button" role="tab" aria-selected={mode === 'gui'} className={mode === 'gui' ? 'btn pri' : 'btn'} onClick={() => { choose('gui'); }}>
            {t('wbg.gui')}
          </button>
        </span>
        {(state.kind !== 'connecting' && (!open || database.trim() !== opened.trim())) && (
          <button type="button" className="btn" onClick={reopen}>
            {open ? t('wb.switch') : t('wb.reopen')}
          </button>
        )}
        {extra}
      </div>
      {mode === 'gui' && (
        <div className="wb-main wb-main-gui">
          <div className="wb-out">
            <Watermark org={org} detail={`${account}@${asset}`} />
            {engine ? (
              <SchemaBrowser
                key={`${String(attempt)}:${opened}`}
                engine={engine}
                run={send}
                exportTables={exportTables}
                cancel={cancelQuery}
                onEdit={(q) => {
                  setSQL(q);
                  choose('cli');
                }}
                onSwitch={(db) => {
                  setDatabase(db);
                  setOutcome(null);
                  setOpened(db);
                  setAttempt((n) => n + 1);
                }}
              />
            ) : (
              <p className="f pad">{state.kind === 'connecting' ? t('wb.connecting') : status}</p>
            )}
          </div>
        </div>
      )}
      <div className="wb-main" hidden={mode === 'gui'}>
        <div className="wb-work">
          <div className="wb-editor">
            <textarea
              ref={editorRef}
              className="wb-sql"
              value={sql}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              aria-label={t('wb.editor')}
              placeholder={t('wb.placeholder')}
              maxLength={1 << 19}
              onChange={(e) => { setSQL(e.target.value); }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                  e.preventDefault();
                  run();
                }
              }}
            />
            <div className="wb-run">
              <button type="button" className="btn pri" disabled={!open || running || sql.trim() === ''} onClick={run}>
                {t('wb.run')}
              </button>
              <span className="f">{t('wb.runHint')}</span>
              <span className="r" />
              {running && (
                <button type="button" className="btn" onClick={cancel}>
                  {t('wb.cancel')}
                </button>
              )}
            </div>
          </div>
          <div className="wb-out" aria-live="polite">
            <Watermark org={org} detail={`${account}@${asset}`} />
            {outcome === null ? (
              <p className="f pad">{t('wb.nothingYet')}</p>
            ) : outcome.kind === 'running' ? (
              <p className="d pad">{t('wb.running')}</p>
            ) : outcome.kind === 'failed' ? (
              <div className="pad">
                <p className="bad wb-error" role="alert">
                  {outcome.code === 'CANCELLED' ? t('wb.cancelled') : outcome.code === 'BUSY' ? t('wb.busy') : outcome.message}
                </p>
                <p className="f">{t('wb.elapsed', { ms: outcome.elapsed })}</p>
              </div>
            ) : (
              <>
                <div className="wb-meta">
                  <span className="f">
                    {t('wb.elapsed', { ms: outcome.elapsed })}
                    {outcome.results.length === 0 && outcome.omitted === 0 && ` · ${t('wb.done')}`}
                    {outcome.omitted > 0 && ` · ${t('wb.omitted', { n: outcome.omitted })}`}
                  </span>
                  <span className="r" />
                  {open && engine !== 'oracle' && outcome.results.some((r) => r.columns.length > 0) && (
                    exporting ? (
                      <button type="button" className="btn" onClick={() => { cancelQuery(exported.id); }}>
                        {t('wbg.cancelExport')}
                      </button>
                    ) : (
                      <button type="button" className="btn" title={t('wb.exportCSVHint')} onClick={() => { exportQuery(outcome.sql); }}>
                        {t('wb.exportCSV')}
                      </button>
                    )
                  )}
                </div>
                {exported && (
                  <p className={exported.kind === 'failed' ? 'bad wb-error pad' : 'f pad'} role="status">
                    {exported.kind === 'running' && t('wbg.exporting', { what: t('wb.theQuery') })}
                    {exported.kind === 'done' && t('wbg.exported', { name: exported.name, size: fmt.size(exported.bytes), sha: exported.sha256.slice(0, 16) })}
                    {exported.kind === 'failed' && exported.message}
                  </p>
                )}
                {outcome.results.map((r, i) => (
                  <ResultView key={i} r={r} n={i + 1} many={outcome.results.length > 1} />
                ))}
              </>
            )}
          </div>
        </div>
        <aside className="wb-history" aria-label={t('wb.history')}>
          <h2 className="sec">{t('wb.history')}</h2>
          {history.length === 0 ? (
            <p className="f">{t('wb.noHistory')}</p>
          ) : (
            <ol>
              {history.map((h) => (
                <li key={h}>
                  <button
                    type="button"
                    className="wb-past"
                    title={h}
                    onClick={() => {
                      setSQL(h);
                      editorRef.current?.focus();
                    }}
                  >
                    {h}
                  </button>
                </li>
              ))}
            </ol>
          )}
          <p className="f">{t('wb.historyHint')}</p>
        </aside>
      </div>
    </div>
  );
}
