// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { REVIEW_STATUSES, useCommandReviews, useDecideReview, type CommandReview, type CommandReviewStatus, type ReviewView } from '../lib/commandReviews';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

const STATUS_CLASS: Record<CommandReviewStatus, string> = { pending: 'st-amb', approved: 'st-go', denied: 'st-red', expired: 'st-off' };

export function ReviewStatus({ status }: { status: CommandReviewStatus }) {
  const t = useT();
  return <span className={`st ${STATUS_CLASS[status]}`}>{t(`crev.status.${status}` as Key)}</span>;
}

/** Seconds left before a pending review ends, as m:ss. */
function left(expires: string, now: number): string {
  const s = Math.max(0, Math.round((Date.parse(expires) - now) / 1000));
  return `${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`;
}

/** One held command: what, who, where, and the decision when the caller may make it. */
function ReviewDetail({ org, review, onClose }: { org: string; review: CommandReview; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const decide = useDecideReview(org);
  const [comment, setComment] = useState('');
  const r = review;
  const title = t('crev.detailTitle', { user: r.username, target: `${r.account_username}@${r.asset_name}` });
  return (
    <section aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b> <ReviewStatus status={r.status} />
      </div>
      <span className="d">{t('crev.command')}</span>
      <code className="pre cmd">{r.command}</code>
      {r.redacted && (
        <>
          <span />
          <span className="f">{t('crev.redacted')}</span>
        </>
      )}
      <span className="d">{t('crev.policy')}</span>
      <span>
        {r.policy.name} <span className="d">v{r.policy.version}</span>
      </span>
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
          <label htmlFor="crev-comment" className="d">
            {t('crev.comment')}
          </label>
          <textarea id="crev-comment" className="box" rows={2} maxLength={1000} value={comment} onChange={(e) => { setComment(e.target.value); }} />
          <p className="full f">{t('crev.decideNote')}</p>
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

/** The commands waiting on the caller, the caller's own, and every review for who reads sessions. */
export function CommandReviewsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const readsAll = permissions.has('sessions:read') || permissions.has('installation:organizations:read');
  const [view, setView] = useState<ReviewView>('to_review');
  const [status, setStatus] = useState<CommandReviewStatus | ''>('');
  const [open, setOpen] = useState<string | null>(null);
  const list = useCommandReviews(orgId, view, view === 'to_review' ? '' : status);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  // When the list was read: the time left counts from there.
  const now = list.dataUpdatedAt;
  // The open review comes from the list, so a decision shows at once.
  const shown = open ? items.find((r) => r.id === open) : undefined;
  const views: { id: ReviewView; label: Key }[] = [
    { id: 'to_review', label: 'crev.view.toReview' },
    { id: 'mine', label: 'crev.view.mine' },
    ...(readsAll ? [{ id: 'all' as const, label: 'crev.view.all' as Key }] : []),
  ];
  return (
    <>
      <div className="head">
        <h1>{t('crev.title')}</h1>
        <span className="d">{t('crev.subtitle')}</span>
      </div>
      {shown && (
        <div className="pn">
          <ReviewDetail key={shown.id} org={orgId} review={shown} onClose={() => { setOpen(null); }} />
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
                <th>{t('crev.command')}</th>
                <th>{t('crev.user')}</th>
                <th>{t('crev.target')}</th>
                <th>{t('crev.policy')}</th>
                <th>{t('crev.created')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t(view === 'to_review' ? 'crev.noneToReview' : 'crev.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => (
                <tr key={r.id} className={`row${open === r.id ? ' sel' : ''}`} onClick={() => { setOpen(r.id); }}>
                  <td>
                    <ReviewStatus status={r.status} />
                    {r.status === 'pending' && <span className="f num"> {left(r.expires_at, now)}</span>}
                  </td>
                  <td className="cmd">
                    <button type="button" className="b link mono" onClick={(e) => { e.stopPropagation(); setOpen(r.id); }}>
                      {r.command.length > 120 ? `${r.command.slice(0, 120)}…` : r.command}
                    </button>
                  </td>
                  <td>{r.username}</td>
                  <td>
                    {r.account_username}@{r.asset_name}
                  </td>
                  <td>{r.policy.name}</td>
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
