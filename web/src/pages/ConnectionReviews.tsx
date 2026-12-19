// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { REVIEW_STATUSES, type CommandReviewStatus } from '../lib/commandReviews';
import { useConnectionReview, useConnectionReviews, useDecideConnection, type ConnectionReview, type ConnectionView } from '../lib/connectionReviews';
import { CONFIRMATION_EVENT } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { ReviewStatus } from './CommandReviews';

/** Seconds left before a pending confirmation ends, as m:ss. */
function left(expires: string, now: number): string {
  const s = Math.max(0, Math.round((Date.parse(expires) - now) / 1000));
  return `${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`;
}

function target(r: ConnectionReview): string {
  return `${r.account_username}@${r.asset_name}`;
}

function Detail({ org, review: r, onClose }: { org: string; review: ConnectionReview; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const decide = useDecideConnection(org);
  const [comment, setComment] = useState('');
  const title = t('cnrev.detailTitle', { user: r.display_name || r.username });
  return (
    <section aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b> <ReviewStatus status={r.status} />
      </div>
      <span className="d">{t('crev.target')}</span>
      <span className="mono">
        {target(r)} <span className="d">· {r.protocol}</span>
      </span>
      <span className="d">{t('srev.from')}</span>
      <span className="mono">{r.client_address}</span>
      <span className="d">{t('crev.created')}</span>
      <span>
        {fmt.stamp(r.created_at)}
        {r.status === 'pending' && ` · ${t('crev.until', { at: fmt.dateTime(r.expires_at) })}`}
      </span>
      {r.decided_at && (
        <>
          <span className="d">{t('crev.decided')}</span>
          <span>
            {r.decided_by_username ? t('crev.decidedBy', { user: r.decided_by_username, at: fmt.dateTime(r.decided_at) }) : fmt.dateTime(r.decided_at)}
            {r.comment && <span className="f"> · {r.comment}</span>}
          </span>
        </>
      )}
      {r.may_decide && (
        <>
          <label htmlFor="cnrev-comment" className="d">
            {t('crev.comment')}
          </label>
          <textarea id="cnrev-comment" className="box" rows={2} maxLength={1000} value={comment} onChange={(e) => { setComment(e.target.value); }} />
        </>
      )}
      {decide.isError && (
        <div className="full">
          <ErrorLine error={decide.error} />
        </div>
      )}
      <div className="full actions">
        {r.may_decide && (
          <>
            <button className="btn pri" type="button" disabled={decide.isPending} onClick={() => { decide.mutate({ id: r.id, approve: true, comment: comment.trim() }); }}>
              {t('crev.approve')}
            </button>
            <button
              className="btn kill"
              type="button"
              disabled={decide.isPending || comment.trim() === ''}
              title={comment.trim() === '' ? t('crev.denyNeedsComment') : undefined}
              onClick={() => { decide.mutate({ id: r.id, approve: false, comment: comment.trim() }); }}
            >
              {t('crev.deny')}
            </button>
          </>
        )}
        <button className="btn" type="button" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
    </section>
  );
}

/** Connections to assets an access policy holds for a reviewer (ADR-0138). */
export function ConnectionReviewsList() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const readsAll = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const [view, setView] = useState<ConnectionView>('to_review');
  const [status, setStatus] = useState<CommandReviewStatus | ''>('');
  const [open, setOpen] = useState<string | null>(null);
  const list = useConnectionReviews(orgId, view, view === 'to_review' ? '' : status);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const now = list.dataUpdatedAt;
  const shown = open ? items.find((r) => r.id === open) : undefined;
  const views: { id: ConnectionView; label: Key }[] = [
    { id: 'to_review', label: 'crev.view.toReview' },
    { id: 'mine', label: 'crev.view.mine' },
    ...(readsAll ? [{ id: 'all' as const, label: 'crev.view.all' as Key }] : []),
  ];
  return (
    <>
      {shown && (
        <div className="pn">
          <Detail key={shown.id} org={orgId} review={shown} onClose={() => { setOpen(null); }} />
        </div>
      )}
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('crev.view')}>
          {views.map((v) => (
            <button key={v.id} type="button" className={`tab${v.id === view ? ' on' : ''}`} aria-pressed={v.id === view} onClick={() => { setView(v.id); setOpen(null); }}>
              {t(v.label)}
            </button>
          ))}
        </span>
        {view !== 'to_review' && (
          <label>
            <span className="d">{t('crev.statusFilter')} </span>
            <select className="box" value={status} onChange={(e) => { setStatus(e.target.value as CommandReviewStatus | ''); }}>
              <option value="">{t('crev.anyStatus')}</option>
              {REVIEW_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {t(`crev.status.${s}` as Key)}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>
      {list.isError && <ErrorLine error={list.error} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('crev.state')}</th>
                <th>{t('crev.user')}</th>
                <th>{t('crev.target')}</th>
                <th>{t('srev.from')}</th>
                <th>{t('crev.created')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={5} className="empty">
                    {t(view === 'to_review' ? 'cnrev.noneToReview' : 'crev.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => (
                <tr key={r.id} className={`row${open === r.id ? ' sel' : ''}`} onClick={() => { setOpen(r.id); }}>
                  <td>
                    <ReviewStatus status={r.status} />
                    {r.status === 'pending' && <span className="f num"> {left(r.expires_at, now)}</span>}
                  </td>
                  <td>
                    <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setOpen(r.id); }}>
                      {r.display_name || r.username}
                    </button>
                  </td>
                  <td className="mono">
                    {target(r)} <span className="d">· {r.protocol}</span>
                  </td>
                  <td className="mono">{r.client_address}</td>
                  <td>{fmt.stamp(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.hasNextPage && (
            <p className="pad">
              <button className="btn" type="button" disabled={list.isFetchingNextPage} onClick={() => { void list.fetchNextPage(); }}>
                {t('crev.more')}
              </button>
            </p>
          )}
        </div>
      )}
    </>
  );
}

function Waiting({ org, id, onClose }: { org: string; id: string; onClose: () => void }) {
  const t = useT();
  const r = useConnectionReview(org, id);
  const [now, setNow] = useState(() => Date.now());
  const pending = !r.data || r.data.status === 'pending';
  useEffect(() => {
    if (!pending) return;
    const tick = setInterval(() => { setNow(Date.now()); }, 1000);
    return () => { clearInterval(tick); };
  }, [pending]);
  const d = r.data;
  return (
    <section className="confirm-panel" role="status" aria-label={t('cnrev.wait')}>
      <b>{t('cnrev.wait')}</b>
      {d && <span className="mono">{target(d)}</span>}
      {r.isError && <ErrorLine error={r.error} />}
      {(!d || d.status === 'pending') && (
        <span>
          {t('cnrev.waiting')} {d && <span className="num">{left(d.expires_at, now)}</span>}
        </span>
      )}
      {d?.status === 'approved' && <span className="callout go">{t('cnrev.approved', { user: d.decided_by_username ?? '' })}</span>}
      {d?.status === 'denied' && (
        <span className="callout bad">
          {t('cnrev.denied', { user: d.decided_by_username ?? '' })}
          {d.comment && ` : ${d.comment}`}
        </span>
      )}
      {d?.status === 'expired' && <span className="callout bad">{t('cnrev.expired')}</span>}
      <button className="btn" type="button" onClick={onClose}>
        {t('common.close')}
      </button>
    </section>
  );
}

/** Follows the confirmation a connection waits for, wherever it was asked from. */
export function ConfirmationPanel() {
  const [wait, setWait] = useState<{ org: string; review: string } | null>(null);
  useEffect(() => {
    const on = (e: Event) => {
      const d = (e as CustomEvent<{ org: string; review: string }>).detail;
      setWait(d);
    };
    window.addEventListener(CONFIRMATION_EVENT, on);
    return () => { window.removeEventListener(CONFIRMATION_EVENT, on); };
  }, []);
  if (!wait) return null;
  return <Waiting key={wait.review} org={wait.org} id={wait.review} onClose={() => { setWait(null); }} />;
}
