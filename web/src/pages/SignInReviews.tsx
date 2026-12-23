// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { REVIEW_STATUSES } from '../lib/commandReviews';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { useDecideSignIn, useSignInReviews, type SignInReview, type SignInReviewStatus, type SignInView } from '../lib/signIn';
import { ReviewStatus } from './CommandReviews';
import { ConnectionReviewsList } from './ConnectionReviews';

/** Seconds left before a pending review ends, as m:ss. */
function left(expires: string, now: number): string {
  const s = Math.max(0, Math.round((Date.parse(expires) - now) / 1000));
  return `${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`;
}

/** A sign-in's state; `notified` is a sign-in a notify rule let in (ADR-0160). */
function SignInStatus({ status }: { status: SignInReviewStatus }) {
  const t = useT();
  return status === 'notified' ? <span className="st st-amb">{t('srev.status.notified')}</span> : <ReviewStatus status={status} />;
}

function Detail({ review: r, onClose }: { review: SignInReview; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const decide = useDecideSignIn();
  const [comment, setComment] = useState('');
  const title = t('srev.detailTitle', { user: r.display_name || r.username });
  return (
    <section aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b> <SignInStatus status={r.status} />
      </div>
      <span className="d">{t('srev.from')}</span>
      <span className="mono">{r.client_address}</span>
      <span className="d">{t('srev.client')}</span>
      <span>
        {t(`sir.client.${r.client}` as Key)} <span className="d">· {r.method}</span>
      </span>
      {r.user_agent && (
        <>
          <span />
          <span className="f">{r.user_agent}</span>
        </>
      )}
      <span className="d">{t('srev.rule')}</span>
      <span>{r.rule_name}</span>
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
          <label htmlFor="srev-comment" className="d">
            {t('crev.comment')}
          </label>
          <textarea id="srev-comment" className="box" rows={2} maxLength={1000} value={comment} onChange={(e) => { setComment(e.target.value); }} />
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

/** Connections to confirm: to assets (ADR-0138), held by an access policy, or to BastionOS itself (ADR-0137). */
export function SignInReviewsPage() {
  const t = useT();
  const [scope, setScope] = useState<'assets' | 'bastion'>('assets');
  const scopes: { id: 'assets' | 'bastion'; label: Key }[] = [
    { id: 'assets', label: 'cnrev.scope.assets' },
    { id: 'bastion', label: 'cnrev.scope.bastion' },
  ];
  return (
    <>
      <div className="head">
        <h1>{t('srev.title')}</h1>
        <span className="tabs" role="group" aria-label={t('cnrev.scope')}>
          {scopes.map((s) => (
            <button key={s.id} type="button" className={`tab${s.id === scope ? ' on' : ''}`} aria-pressed={s.id === scope} onClick={() => { setScope(s.id); }}>
              {t(s.label)}
            </button>
          ))}
        </span>
      </div>
      {scope === 'assets' ? <ConnectionReviewsList /> : <SignInReviewsList />}
    </>
  );
}

/** Sign-ins held by a review rule (ADR-0137): those waiting on the caller, the caller's own, and all for who manages users. */
function SignInReviewsList() {
  const t = useT();
  const fmt = useDateFormat();
  const { permissions } = useSession();
  const readsAll = permissions.has('installation:users:read');
  const [view, setView] = useState<SignInView>('to_review');
  const [status, setStatus] = useState<SignInReviewStatus | ''>('');
  const [open, setOpen] = useState<string | null>(null);
  const list = useSignInReviews(view, view === 'to_review' ? '' : status);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const now = list.dataUpdatedAt;
  const shown = open ? items.find((r) => r.id === open) : undefined;
  const views: { id: SignInView; label: Key }[] = [
    { id: 'to_review', label: 'crev.view.toReview' },
    { id: 'mine', label: 'crev.view.mine' },
    { id: 'notices', label: 'srev.view.notices' },
    ...(readsAll ? [{ id: 'all' as const, label: 'crev.view.all' as Key }] : []),
  ];
  return (
    <>
      {shown && (
        <div className="pn">
          <Detail key={shown.id} review={shown} onClose={() => { setOpen(null); }} />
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
        {view !== 'to_review' && view !== 'notices' && (
          <label>
            <span className="d">{t('crev.statusFilter')} </span>
            <select className="box" value={status} onChange={(e) => { setStatus(e.target.value as SignInReviewStatus | ''); }}>
              <option value="">{t('crev.anyStatus')}</option>
              {REVIEW_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {t(`crev.status.${s}` as Key)}
                </option>
              ))}
              <option value="notified">{t('srev.status.notified')}</option>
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
                <th>{t('srev.from')}</th>
                <th>{t('srev.client')}</th>
                <th>{t('srev.rule')}</th>
                <th>{t('crev.created')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t(view === 'to_review' ? 'srev.noneToReview' : 'crev.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => (
                <tr key={r.id} className={`row${open === r.id ? ' sel' : ''}`} onClick={() => { setOpen(r.id); }}>
                  <td>
                    <SignInStatus status={r.status} />
                    {r.status === 'pending' && <span className="f num"> {left(r.expires_at, now)}</span>}
                  </td>
                  <td>
                    <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setOpen(r.id); }}>
                      {r.display_name || r.username}
                    </button>
                  </td>
                  <td className="mono">{r.client_address}</td>
                  <td>{t(`sir.client.${r.client}` as Key)}</td>
                  <td>{r.rule_name}</td>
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
