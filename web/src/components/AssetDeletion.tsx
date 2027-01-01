// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type ReactNode, type SyntheticEvent } from 'react';
import { useDecideDeletion, useDeletionRequests, usePendingText, useRequestDeletion, type DeletionRequest, type PendingDeletion } from '../lib/deletionRequests';
import { useDateFormat, useT } from '../lib/i18n';
import { useAssetDeletion } from '../lib/inventory';
import { useSession } from '../lib/session';
import { IconBtn } from './Icon';
import { ErrorLine, Loading } from './ui';

/*
 * Deleting an asset (ADR-0164, ADR-0165): anyone who sees it asks, one
 * request at a time; somebody else reads what goes, then approves, which
 * deletes it, or refuses.
 */

function Dialog({ title, onClose, onSubmit, children }: { title: string; onClose: () => void; onSubmit: () => void; children: ReactNode }) {
  const t = useT();
  const ref = useRef<HTMLFormElement>(null);
  // The keyboard goes into the dialog, or Escape would not close it.
  useEffect(() => {
    if (!ref.current?.contains(document.activeElement)) ref.current?.focus();
  }, []);
  return (
    <div
      className="overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') onClose();
      }}
    >
      <form
        ref={ref}
        tabIndex={-1}
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onSubmit={(e: SyntheticEvent) => {
          e.preventDefault();
          onSubmit();
        }}
      >
        <div className="dialog-head">
          <b>{title}</b>
          <IconBtn id="x" label={t('common.close')} className="end" onClick={onClose} />
        </div>
        {children}
      </form>
    </div>
  );
}

/** Asks for the deletion of an asset: why, and what becomes of its history. */
export function RequestDeletion({ org, asset, onClose }: { org: string; asset: { id: string; name: string }; onClose: () => void }) {
  const t = useT();
  const ask = useRequestDeletion(org);
  const [reason, setReason] = useState('');
  const [erase, setErase] = useState(false);
  return (
    <Dialog
      title={t('assets.del.askTitle', { name: asset.name })}
      onClose={onClose}
      onSubmit={() => {
        if (reason.trim() !== '') ask.mutate({ asset: asset.id, reason: reason.trim(), erase }, { onSuccess: onClose });
      }}
    >
      <div className="field">
        <textarea className="box" rows={2} required maxLength={1000} autoFocus aria-label={t('assets.del.reason')} placeholder={t('assets.del.reason')} value={reason} onChange={(e) => { setReason(e.target.value); }} />
      </div>
      <div className="install-choice" role="radiogroup" aria-label={t('assets.del.history')}>
        <label className="check">
          <input type="radio" name="asset-history" checked={!erase} onChange={() => { setErase(false); }} /> {t('assets.del.keep')}
        </label>
        <label className="check">
          <input type="radio" name="asset-history" checked={erase} onChange={() => { setErase(true); }} /> {t('assets.del.erase')}
        </label>
      </div>
      {erase && <p className="callout bad">{t('assets.del.final')}</p>}
      {ask.isError && <ErrorLine error={ask.error} />}
      <div className="actions">
        <button type="submit" className="btn pri" disabled={ask.isPending || reason.trim() === ''}>
          {t('assets.del.send')}
        </button>
        <button type="button" className="btn" onClick={onClose}>
          {t('common.cancel')}
        </button>
      </div>
    </Dialog>
  );
}

/**
 * A request, for who may approve it: who asks and why, what goes, what
 * stands in the way, then approve or refuse.
 */
export function ReviewDeletion({ org, request: r, onClose, onDeleted }: { org: string; request: DeletionRequest; onClose: () => void; onDeleted?: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const { session } = useSession();
  const preview = useAssetDeletion(org, r.asset_id);
  const decide = useDecideDeletion(org);
  const [comment, setComment] = useState('');
  const d = preview.data;
  const erase = r.history === 'erase';
  const mine = r.requested_by === session.user.id;
  const active = r.asset_status === 'active';
  const noRight = erase && !r.may_erase_history;
  const blocked = active || noRight || !d || d.open_sessions > 0 || d.jump_zones.length > 0;
  const words = comment.trim();
  return (
    <Dialog
      title={t('assets.del.title', { name: r.asset_name })}
      onClose={onClose}
      onSubmit={() => {
        if (!blocked) decide.mutate({ id: r.id, action: 'approve', comment: words }, { onSuccess: onDeleted ?? onClose });
      }}
    >
      <div className="kv">
        <span>{t('assets.del.by')}</span>
        <span>
          {r.requested_by_username} <span className="d">{fmt.dateTime(r.created_at)}</span>
        </span>
        <span>{t('dreq.reason')}</span>
        <span>{r.reason}</span>
        <span>{t('dreq.history')}</span>
        <span className={erase ? 'bad' : undefined}>{t(erase ? 'dreq.erased' : 'dreq.kept')}</span>
        {d && (
          <>
            {d.rules_changed > 0 && (
              <>
                <span>{t('assets.del.rulesChanged')}</span>
                <span>{d.rules_changed}</span>
              </>
            )}
            {d.rules_deleted > 0 && (
              <>
                <span>{t('assets.del.rulesDeleted')}</span>
                <span>{d.rules_deleted}</span>
              </>
            )}
            {d.sessions > 0 && (
              <>
                <span>{t('assets.del.sessions')}</span>
                <span>{d.sessions}</span>
                <span>{t('assets.del.recordings')}</span>
                <span>{d.recordings > 0 ? `${String(d.recordings)} (${fmt.size(d.recording_bytes)})` : 0}</span>
                <span>{t('assets.del.commands')}</span>
                <span>{d.commands}</span>
                <span>{t('assets.del.files')}</span>
                <span>{d.file_transfers}</span>
              </>
            )}
          </>
        )}
      </div>
      {preview.isPending && <Loading />}
      {preview.isError && <ErrorLine error={preview.error} />}
      {active && <p className="callout bad">{t('assets.del.active')}</p>}
      {noRight && <p className="callout bad">{t('assets.del.eraseRight')}</p>}
      {d && d.open_sessions > 0 && <p className="callout bad">{t('assets.del.open', { n: d.open_sessions })}</p>}
      {d && d.jump_zones.length > 0 && <p className="callout bad">{t('assets.del.jump', { zones: d.jump_zones.join(', ') })}</p>}
      {!blocked && <p className={erase ? 'callout bad' : 'd'}>{t(erase ? 'assets.del.final' : 'assets.del.gone')}</p>}
      {mine && <p className="callout">{t('assets.del.alone')}</p>}
      <div className="field">
        <input className="box" maxLength={1000} aria-label={t('crev.comment')} placeholder={t('crev.comment')} value={comment} onChange={(e) => { setComment(e.target.value); }} />
      </div>
      {decide.isError && <ErrorLine error={decide.error} />}
      <div className="actions">
        <button type="submit" className="btn kill" disabled={blocked || decide.isPending}>
          {t(erase ? 'assets.del.goErase' : 'assets.del.approve')}
        </button>
        {!mine && (
          <button
            type="button"
            className="btn"
            disabled={words === '' || decide.isPending}
            title={words === '' ? t('crev.denyNeedsComment') : undefined}
            onClick={() => { decide.mutate({ id: r.id, action: 'deny', comment: words }, { onSuccess: onClose }); }}
          >
            {t('apv.deny')}
          </button>
        )}
        <button type="button" className="btn" onClick={onClose}>
          {t('common.cancel')}
        </button>
      </div>
    </Dialog>
  );
}

/**
 * On an asset whose deletion is asked for: everyone reads it, who asked
 * withdraws it, who may approve examines it.
 */
export function PendingDeletionBanner({ org, pending, approver, onDeleted }: { org: string; pending: PendingDeletion; approver: boolean; onDeleted: () => void }) {
  const t = useT();
  const text = usePendingText();
  const decide = useDecideDeletion(org);
  const requests = useDeletionRequests(org, 'to_review', '', approver);
  const [open, setOpen] = useState(false);
  const request = requests.data?.pages.flatMap((p) => p.items).find((r) => r.id === pending.id);
  return (
    <>
      <div className="callout actions" role="status">
        <span>{text(pending)}</span>
        <span className="r actions">
          {request?.may_decide && (
            <button type="button" className="btn" onClick={() => { setOpen(true); }}>
              {t('assets.del.examine')}
            </button>
          )}
          {pending.mine && (
            <button type="button" className="btn" disabled={decide.isPending} onClick={() => { decide.mutate({ id: pending.id, action: 'cancel' }); }}>
              {t('assets.del.withdraw')}
            </button>
          )}
        </span>
      </div>
      {decide.isError && <ErrorLine error={decide.error} />}
      {open && request && <ReviewDeletion org={org} request={request} onClose={() => { setOpen(false); }} onDeleted={onDeleted} />}
    </>
  );
}
