// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Fragment, useState } from 'react';
import { Link } from 'react-router';
import { ScopeNote } from '../components/ScopeNote';
import { ErrorLine, Loading } from '../components/ui';
import { duration, isOpen, useConnectionActivity, useConnections } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import { useCanMonitor } from '../lib/live';
import { useSession } from '../lib/session';
import { StatusCell, TerminateForm } from './Connections';

/**
 * The sessions page of the classic layout: online and history as tabs of
 * one panel, a filter on the page shown, the actions as links in each
 * row and the termination asked in place, with its reason (EP-SSH-05).
 */
export function ClassicSessions() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const canTerminate = permissions.has('sessions:terminate') || permissions.has('installation:organizations:write');
  const canReplay = permissions.has('recordings:read') || permissions.has('installation:audit:read');
  const canFiles = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const canMonitor = useCanMonitor();
  const [open, setOpen] = useState(true);
  const [q, setQ] = useState('');
  const [ending, setEnding] = useState<string | null>(null);
  const [pager, setPager] = useState<{ key: string; cursors: string[] }>({ key: '', cursors: [] });
  const key = `${orgId}:${String(open)}`;
  const cursors = pager.key === key ? pager.cursors : [];
  const conns = useConnections(orgId, open, cursors.at(-1));
  const activity = useConnectionActivity(orgId, 1);
  // The previous tab's or page's rows are kept while the next load: they
  // must not be counted or shown as this tab's.
  const loading = conns.isPending || conns.isPlaceholderData;
  const next = conns.data?.next_cursor;
  // Durations as of the last refresh (every 5 seconds for the online tab).
  const now = new Date(conns.dataUpdatedAt);
  const needle = q.trim().toLowerCase();
  const items = (conns.data?.items ?? []).filter(
    (c) => !needle || [c.username, c.asset_name, c.account_username, c.client_address].some((v) => v.toLowerCase().includes(needle)),
  );
  const tabs = [
    { open: true, label: activity.data ? `${t('cs.live')} (${String(activity.data.open)})` : t('cs.live') },
    { open: false, label: t('cs.history') },
  ];
  const target = (c: { username: string; account_username: string; asset_name: string }) => ({
    user: c.username,
    target: `${c.account_username}@${c.asset_name}`,
  });

  return (
    <div className="cs">
      <div className="head">
        <h1>{t('cs.title')}</h1>
        {activity.data && (
          <span className="cs-live">
            <i aria-hidden="true" />
            {t('cs.online', { n: activity.data.open })}
          </span>
        )}
      </div>
      <ScopeNote />
      <section className="pn cs-panel">
        <div className="tabs" role="group" aria-label={t('cs.tabs')}>
          {tabs.map((v) => (
            <button
              key={String(v.open)}
              type="button"
              className={`tab${v.open === open ? ' on' : ''}`}
              aria-pressed={v.open === open}
              onClick={() => {
                setOpen(v.open);
                setEnding(null);
              }}
            >
              {v.label}
            </button>
          ))}
        </div>
        <div className="cs-tool">
          <input
            className="in"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
            }}
            placeholder={t('cs.search')}
            aria-label={t('cs.searchLabel')}
            maxLength={200}
          />
          {!loading && <span className="r d">{t('cs.count', { n: items.length })}</span>}
        </div>
        {conns.isError && <ErrorLine error={conns.error} />}
        {loading ? (
          <Loading />
        ) : conns.data?.items.length === 0 ? (
          <p className="d cs-empty">{open ? t('conn.noneOpen') : t('conn.none')}</p>
        ) : (
          <div className="cs-tw">
            <table>
              <thead>
                <tr>
                  <th>{t('cs.user')}</th>
                  <th>{t('cs.asset')}</th>
                  <th>{t('cs.account')}</th>
                  <th>{t('cs.origin')}</th>
                  <th>{t('cs.start')}</th>
                  <th className="num">{t('cs.duration')}</th>
                  <th>{t('cs.state')}</th>
                  <th>{t('cs.actions')}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => {
                  const start = c.started_at ?? c.authorized_at;
                  const term = c.termination;
                  const who = target(c);
                  return (
                    <Fragment key={c.id}>
                      <tr className={ending === c.id ? 'cs-on' : undefined}>
                        <td className="b">{c.username || <span className="f">{c.user_id.slice(0, 8)}</span>}</td>
                        <td>
                          <Link to={`/admin/sessions/${c.id}/recordings`}>{c.asset_name}</Link> <span className="proto">{c.protocol.toUpperCase()}</span>
                        </td>
                        <td>{c.account_username}</td>
                        <td className="d">{c.client_address || '—'}</td>
                        <td className="d">{fmt.dateTime(start)}</td>
                        <td className="num">{duration(start, c.ended_at ? new Date(c.ended_at) : now)}</td>
                        <td>
                          <StatusCell c={c} />
                          {term && (
                            <div className="f cs-why" title={t('conn.terminatedAt', { at: fmt.dateTime(term.requested_at) })}>
                              {term.reason}
                            </div>
                          )}
                          {!term && c.reason && <div className="f cs-why">{c.reason}</div>}
                        </td>
                        <td>
                          <span className="cs-acts">
                            {canMonitor && c.status === 'active' && c.protocol === 'ssh' && !term && (
                              <Link to={`/admin/sessions/${c.id}/live`} aria-label={t('conn.watchFor', who)}>
                                {t('cs.watch')}
                              </Link>
                            )}
                            {canReplay && c.started_at && (
                              <Link to={`/admin/sessions/${c.id}/recordings`} aria-label={t('conn.recordingsFor', who)}>
                                {t('cs.replay')}
                              </Link>
                            )}
                            {canFiles && c.started_at && (
                              <Link to={`/admin/sessions/${c.id}/commands`} aria-label={t('conn.commandsFor', who)}>
                                {t('cs.commands')}
                              </Link>
                            )}
                            {canFiles && c.started_at && (
                              <Link to={`/admin/sessions/${c.id}/transfers`} aria-label={t('conn.transfersFor', who)}>
                                {t('cs.files')}
                              </Link>
                            )}
                            {canTerminate && isOpen(c) && !term && (
                              <button
                                type="button"
                                className="btn kill"
                                aria-pressed={ending === c.id}
                                aria-label={t('conn.terminateFor', who)}
                                onClick={() => {
                                  setEnding(ending === c.id ? null : c.id);
                                }}
                              >
                                {t('cs.cut')}
                              </button>
                            )}
                          </span>
                        </td>
                      </tr>
                      {canTerminate && ending === c.id && isOpen(c) && !term && (
                        <tr className="cs-cut">
                          <td colSpan={8}>
                            <TerminateForm
                              org={orgId}
                              conn={c}
                              onDone={() => {
                                setEnding(null);
                              }}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {items.length === 0 && (
                  <tr>
                    <td className="empty" colSpan={8}>
                      {t('cs.noMatch')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
        <div className="cs-pag">
          <span className="f">{open ? t('conn.refresh') : t('conn.history')}</span>
          <span className="r">{t('cs.page', { n: cursors.length + 1 })}</span>
          <button
            type="button"
            className="btn"
            aria-label={t('cs.prev')}
            disabled={cursors.length === 0}
            onClick={() => {
              setPager({ key, cursors: cursors.slice(0, -1) });
            }}
          >
            ‹
          </button>
          <button
            type="button"
            className="btn"
            aria-label={t('cs.next')}
            disabled={loading || !next}
            onClick={() => {
              if (next) setPager({ key, cursors: [...cursors, next] });
            }}
          >
            ›
          </button>
        </div>
      </section>
    </div>
  );
}
