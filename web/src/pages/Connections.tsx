// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Fragment, useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import { Icon } from '../components/Icon';
import { ScopeNote } from '../components/ScopeNote';
import { ErrorLine, Loading, Pager } from '../components/ui';
import { duration, isOpen, MAX_TERMINATE_REASON, useConnectionActivity, useConnections, useTerminateConnection, type Connection } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import { useCanMonitor } from '../lib/live';
import { useSession } from '../lib/session';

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

/**
 * The sessions page of the organization: online and history as tabs of
 * one panel, a filter on the page shown, the actions as symbols in each
 * row and the termination asked in place, with its reason (EP-SSH-05).
 */
export function ConnectionsPage() {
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
    <>
      <div className="head">
        <h1>{t('cs.title')}</h1>
      </div>
      <ScopeNote />
      <div className="filter">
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
        <input
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
          }}
          placeholder={t('cs.search')}
          aria-label={t('cs.searchLabel')}
          maxLength={200}
        />
        {!loading && <span className="d end">{t('cs.count', { n: items.length })}</span>}
      </div>
      {conns.isError && <ErrorLine error={conns.error} />}
      {loading ? (
        <Loading />
      ) : conns.data?.items.length === 0 ? (
        <p className="d">{open ? t('conn.noneOpen') : t('conn.none')}</p>
      ) : (
        <div className="wrap">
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
                <th><span className="sr-only">{t('cs.actions')}</span></th>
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
                      <td>{c.username || <span className="f">{c.user_id.slice(0, 8)}</span>}</td>
                      <td>
                        <Link to={`/admin/sessions/${c.id}/recordings`}>{c.asset_name}</Link> <span className="f">{c.protocol}</span>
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
                            <Link className="ib" to={`/admin/sessions/${c.id}/live`} title={t('cs.watch')} aria-label={t('conn.watchFor', who)}>
                              <Icon id="eye" />
                            </Link>
                          )}
                          {canReplay && c.started_at && (
                            <Link className="ib" to={`/admin/sessions/${c.id}/recordings`} title={t('cs.replay')} aria-label={t('conn.recordingsFor', who)}>
                              <Icon id="play" />
                            </Link>
                          )}
                          {canFiles && c.started_at && (
                            <Link className="ib" to={`/admin/sessions/${c.id}/commands`} title={t('cs.commands')} aria-label={t('conn.commandsFor', who)}>
                              <Icon id="commands" />
                            </Link>
                          )}
                          {canFiles && c.started_at && (
                            <Link className="ib" to={`/admin/sessions/${c.id}/transfers`} title={t('cs.files')} aria-label={t('conn.transfersFor', who)}>
                              <Icon id="folder" />
                            </Link>
                          )}
                          {canTerminate && isOpen(c) && !term && (
                            <button
                              type="button"
                              className="ib kill"
                              aria-pressed={ending === c.id}
                              title={t('cs.cut')}
                              aria-label={t('conn.terminateFor', who)}
                              onClick={() => {
                                setEnding(ending === c.id ? null : c.id);
                              }}
                            >
                              <Icon id="power" />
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
      <Pager
        page={cursors.length + 1}
        note={open ? t('conn.refresh') : t('conn.history')}
        onPrev={cursors.length > 0 ? () => { setPager({ key, cursors: cursors.slice(0, -1) }); } : undefined}
        onNext={!loading && next ? () => { setPager({ key, cursors: [...cursors, next] }); } : undefined}
      />
    </>
  );
}
