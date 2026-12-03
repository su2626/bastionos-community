// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { duration, isOpen, MAX_TERMINATE_REASON, useConnections, useTerminateConnection, type Connection } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import { useCanMonitor } from '../lib/live';
import { useSession } from '../lib/session';
import { skinOf } from '../lib/themes';
import { ClassicSessions } from './ClassicSessions';
import { ScopeNote } from '../components/ScopeNote';

export function StatusCell({ c }: { c: Connection }) {
  const t = useT();
  if (c.termination && isOpen(c)) return <span className="st st-amb">{t('conn.ending')}</span>;
  switch (c.status) {
    case 'active':
      return <span className="st st-go">{t('conn.active')}</span>;
    case 'authorized':
      return <span className="st st-off">{t('conn.authorized')}</span>;
    case 'failed':
      return <span className="st st-red">{t('conn.failed')}</span>;
    default:
      return <span className="st st-off">{t('conn.closed')}</span>;
  }
}

/** Asks for the reason, then for the termination of one connection. */
export function TerminateForm({ org, conn, onDone }: { org: string; conn: Connection; onDone: () => void }) {
  const t = useT();
  const terminate = useTerminateConnection(org);
  const [reason, setReason] = useState('');
  const title = t('conn.terminateTitle', { user: conn.username, target: `${conn.account_username}@${conn.asset_name}` });
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    terminate.mutate({ id: conn.id, reason: reason.trim() }, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
      </div>
      <label htmlFor="term-reason" className="d">
        {t('conn.reason')}
      </label>
      <input
        id="term-reason"
        className="box"
        required
        autoFocus
        maxLength={MAX_TERMINATE_REASON}
        placeholder={t('conn.reasonHint')}
        value={reason}
        onChange={(e) => { setReason(e.target.value); }}
      />
      {terminate.isError && (
        <div className="full">
          <ErrorLine error={terminate.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn kill" type="submit" disabled={terminate.isPending || reason.trim() === ''}>
          {t('conn.terminateConfirm')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        <span className="f">{t('conn.terminateNote')}</span>
      </div>
    </form>
  );
}

/** Connection history of the organization, with the open ones first in view (EP-SSH-05). */
export function ConnectionsPage() {
  const { session } = useSession();
  return skinOf(session.preferences.ui_theme) === 'classic' ? <ClassicSessions /> : <ConsoleConnections />;
}

function ConsoleConnections() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const canTerminate = permissions.has('sessions:terminate') || permissions.has('installation:organizations:write');
  const canReplay = permissions.has('recordings:read') || permissions.has('installation:audit:read');
  const canFiles = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const canMonitor = useCanMonitor();
  const actions = canTerminate || canReplay || canFiles || canMonitor;
  const [open, setOpen] = useState(true);
  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const key = `${orgId}:${String(open)}`;
  const cursors = pager.key === key ? pager.cursors : [];
  const conns = useConnections(orgId, open, cursors.at(-1));
  const [ending, setEnding] = useState<string | null>(null);
  const next = conns.data?.next_cursor;
  const now = new Date();
  const target = conns.data?.items.find((c) => c.id === ending && isOpen(c) && !c.termination);
  const views = [
    { open: true, label: t('conn.open') },
    { open: false, label: t('conn.all') },
  ];

  return (
    <>
      <div className="head">
        <h1>{t('conn.title')}</h1>
        <span className="d">{open ? t('conn.subtitleOpen') : t('conn.subtitleAll')}</span>
      </div>
      <ScopeNote />
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('conn.view')}>
          {views.map((v) => (
            <button
              key={String(v.open)}
              type="button"
              className={`tab${v.open === open ? ' on' : ''}`}
              aria-pressed={v.open === open}
              onClick={() => { setOpen(v.open); setEnding(null); }}
            >
              {v.label}
            </button>
          ))}
        </span>
      </div>
      {conns.isError && <ErrorLine error={conns.error} />}
      {conns.isPending ? (
        <Loading />
      ) : conns.data?.items.length === 0 ? (
        <p className="d pad">{open ? t('conn.noneOpen') : t('conn.none')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('conn.status')}</th>
                <th>{t('conn.user')}</th>
                <th>{t('conn.target')}</th>
                <th>{t('conn.client')}</th>
                <th>{t('conn.started')}</th>
                <th>{t('conn.duration')}</th>
                <th>{t('conn.detail')}</th>
                {actions && <th className="num" />}
              </tr>
            </thead>
            <tbody>
              {conns.data?.items.map((c) => {
                const start = c.started_at ?? c.authorized_at;
                const term = c.termination;
                return (
                  <tr key={c.id}>
                    <td>
                      <StatusCell c={c} />
                    </td>
                    <td>{c.username || <span className="f">{c.user_id.slice(0, 8)}</span>}</td>
                    <td>
                      {c.account_username}@{c.asset_name} <span className="d">{c.protocol}</span>
                    </td>
                    <td className="d">{c.client_address}</td>
                    <td className="d">{fmt.dateTime(start)}</td>
                    <td className="d">{duration(start, c.ended_at ? new Date(c.ended_at) : now)}</td>
                    <td>
                      {term ? (
                        <span title={t('conn.terminatedAt', { at: fmt.dateTime(term.requested_at) })}>
                          <span className="hi">{t('conn.terminatedBecause')}</span> {term.reason}
                        </span>
                      ) : (
                        c.reason && <span className="tag">{c.reason}</span>
                      )}
                    </td>
                    {actions && (
                      <td className="num">
                        {canMonitor && c.status === 'active' && c.protocol === 'ssh' && !term && (
                          <Link
                            className="btn"
                            to={`/admin/sessions/${c.id}/live`}
                            aria-label={t('conn.watchFor', { user: c.username, target: `${c.account_username}@${c.asset_name}` })}
                          >
                            {t('conn.watch')}
                          </Link>
                        )}
                        {canReplay && c.started_at && (
                          <Link
                            className="btn"
                            to={`/admin/sessions/${c.id}/recordings`}
                            aria-label={t('conn.recordingsFor', { user: c.username, target: `${c.account_username}@${c.asset_name}` })}
                          >
                            {t('conn.recordings')}
                          </Link>
                        )}
                        {canFiles && c.started_at && (
                          <Link
                            className="btn"
                            to={`/admin/sessions/${c.id}/commands`}
                            aria-label={t('conn.commandsFor', { user: c.username, target: `${c.account_username}@${c.asset_name}` })}
                          >
                            {t('conn.commands')}
                          </Link>
                        )}
                        {canFiles && c.started_at && (
                          <Link
                            className="btn"
                            to={`/admin/sessions/${c.id}/transfers`}
                            aria-label={t('conn.transfersFor', { user: c.username, target: `${c.account_username}@${c.asset_name}` })}
                          >
                            {t('conn.transfers')}
                          </Link>
                        )}
                        {canTerminate && isOpen(c) && !term && (
                          <button
                            type="button"
                            className="btn kill"
                            aria-pressed={ending === c.id}
                            aria-label={t('conn.terminateFor', { user: c.username, target: `${c.account_username}@${c.asset_name}` })}
                            onClick={() => { setEnding(ending === c.id ? null : c.id); }}
                          >
                            {t('conn.terminate')}
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {canTerminate && target && (
        <div className="pad">
          <TerminateForm key={target.id} org={orgId} conn={target} onDone={() => { setEnding(null); }} />
        </div>
      )}
      <div className="keys">
        <span>{open ? t('conn.refresh') : t('conn.history')}</span>
        <span className="r">
          {t('keys.page', { n: cursors.length + 1 })}
          <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setPager({ key, cursors: cursors.slice(0, -1) }); }}>
            [ {t('keys.prev')}
          </button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setPager({ key, cursors: [...cursors, next] }); }}>
            {t('keys.next')} ]
          </button>
        </span>
      </div>
    </>
  );
}
