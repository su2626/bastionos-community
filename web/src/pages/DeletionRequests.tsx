// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { ReviewDeletion } from '../components/AssetDeletion';
import { ErrorLine, Loading } from '../components/ui';
import { DELETION_STATUSES, useDecideDeletion, useDeletionRequests, type DeletionStatus, type DeletionView } from '../lib/deletionRequests';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

const STATUS: Record<DeletionStatus, { label: Key; tone: string }> = {
  pending: { label: 'crev.status.pending', tone: 'st-amb' },
  approved: { label: 'dreq.status.approved', tone: 'st-go' },
  denied: { label: 'crev.status.denied', tone: 'st-red' },
  cancelled: { label: 'dreq.status.cancelled', tone: 'st-off' },
};

/** The requests to delete an asset (ADR-0165): those to decide, one's own, and all of them. */
export function DeletionRequestsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const readsAll = permissions.has('assets:read') || permissions.has('installation:organizations:read');
  const approves = permissions.has('assets:delete') || permissions.has('installation:organizations:write');
  const [chosen, setView] = useState<DeletionView | null>(null);
  const view = chosen ?? (approves ? 'to_review' : 'mine');
  const [status, setStatus] = useState<DeletionStatus | ''>('');
  const [open, setOpen] = useState<string | null>(null);
  const list = useDeletionRequests(orgId, view, view === 'to_review' ? '' : status);
  const decide = useDecideDeletion(orgId);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const shown = items.find((r) => r.id === open);
  const views: { id: DeletionView; label: Key }[] = [
    ...(approves ? [{ id: 'to_review' as const, label: 'crev.view.toReview' as Key }] : []),
    { id: 'mine', label: 'crev.view.mine' },
    ...(readsAll ? [{ id: 'all' as const, label: 'crev.view.all' as Key }] : []),
  ];
  return (
    <>
      <div className="head">
        <h1>{t('dreq.title')}</h1>
      </div>
      {shown && <ReviewDeletion org={orgId} request={shown} onClose={() => { setOpen(null); }} />}
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('crev.view')}>
          {views.map((v) => (
            <button key={v.id} type="button" className={`tab${v.id === view ? ' on' : ''}`} aria-pressed={v.id === view} onClick={() => { setView(v.id); }}>
              {t(v.label)}
            </button>
          ))}
        </span>
        {view !== 'to_review' && (
          <label>
            <span className="d">{t('crev.statusFilter')} </span>
            <select className="box" value={status} onChange={(e) => { setStatus(e.target.value as DeletionStatus | ''); }}>
              <option value="">{t('crev.anyStatus')}</option>
              {DELETION_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {t(STATUS[s].label)}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>
      {list.isError && <ErrorLine error={list.error} />}
      {decide.isError && <ErrorLine error={decide.error} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('crev.state')}</th>
                <th>{t('dreq.asset')}</th>
                <th>{t('crev.user')}</th>
                <th>{t('dreq.reason')}</th>
                <th>{t('dreq.history')}</th>
                <th>{t('crev.created')}</th>
                <th>{t('crev.decided')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">
                    {t('dreq.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => (
                <tr key={r.id}>
                  <td>
                    <span className={`st ${STATUS[r.status].tone}`}>{t(STATUS[r.status].label)}</span>
                  </td>
                  <td className="b">{r.asset_status && readsAll ? <Link to={`/admin/assets/${r.asset_id}`}>{r.asset_name}</Link> : r.asset_name}</td>
                  <td>{r.requested_by_username}</td>
                  <td>{r.reason}</td>
                  <td>{t(r.history === 'erase' ? 'dreq.erased' : 'dreq.kept')}</td>
                  <td>{fmt.stamp(r.created_at)}</td>
                  <td>
                    {r.decided_at && r.status !== 'cancelled' && t('crev.decidedBy', { user: r.decided_by_username ?? '', at: fmt.dateTime(r.decided_at) })}
                    {r.comment && <span className="f"> · {r.comment}</span>}
                  </td>
                  <td>
                    <span className="actions">
                      {r.may_decide && (
                        <button type="button" className="btn" onClick={() => { setOpen(r.id); }}>
                          {t('assets.del.examine')}
                        </button>
                      )}
                      {view === 'mine' && r.status === 'pending' && (
                        <button type="button" className="btn" disabled={decide.isPending} onClick={() => { decide.mutate({ id: r.id, action: 'cancel' }); }}>
                          {t('assets.del.withdraw')}
                        </button>
                      )}
                    </span>
                  </td>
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
