// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { Combo } from '../components/Combo';
import { Info } from '../components/Info';
import { ErrorLine, Loading } from '../components/ui';
import {
  MAX_REQUEST_MINUTES,
  REQUEST_STATUSES,
  formatMinutes,
  inForce,
  seen,
  useAccessRequest,
  useAccessRequests,
  useAccessWorkflow,
  useRequestActions,
  useRequestTargets,
  type AccessRequest,
  type AccessRequestStatus,
  type RequestView,
  type RequestableAccount,
} from '../lib/accessRequests';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ACTIONS, fromLocalInput, toLocalInput, type PolicyAction } from '../lib/policies';
import { useSession } from '../lib/session';

const STATUS_CLASS: Record<AccessRequestStatus, string> = {
  pending: 'st-amb',
  approved: 'st-go',
  denied: 'st-red',
  revoked: 'st-red',
  cancelled: 'st-off',
  expired: 'st-off',
  ended: 'st-off',
};

export function RequestStatus({ status }: { status: AccessRequestStatus }) {
  const t = useT();
  return <span className={`st ${STATUS_CLASS[status]}`}>{t(`areq.status.${status}` as Key)}</span>;
}

function target(a: RequestableAccount): string {
  return `${a.username}@${a.asset_name}`;
}

function useMinutes() {
  const t = useT();
  return (m: number) => formatMinutes(m, { d: t('areq.unit.d'), h: t('areq.unit.h'), min: t('areq.unit.min') });
}

type Unit = 'min' | 'h' | 'd';
const UNIT_MINUTES: Record<Unit, number> = { min: 1, h: 60, d: 1440 };

/** A duration in the largest unit that holds it whole. */
function inUnit(m: number): { amount: string; unit: Unit } {
  const unit = m % 1440 === 0 ? 'd' : m % 60 === 0 ? 'h' : 'min';
  return { amount: String(m / UNIT_MINUTES[unit]), unit };
}

/** An amount and its unit. */
function DurationInput({ id, amount, unit, onAmount, onUnit }: { id: string; amount: string; unit: Unit; onAmount: (v: string) => void; onUnit: (u: Unit) => void }) {
  const t = useT();
  return (
    <>
      <input id={id} className="box hm" type="number" min="0" step="any" required value={amount} onChange={(e) => { onAmount(e.target.value); }} />{' '}
      <select className="box unit" aria-label={t('areq.unit')} value={unit} onChange={(e) => { onUnit(e.target.value as Unit); }}>
        <option value="min">{t('areq.unit.minutes')}</option>
        <option value="h">{t('areq.unit.hours')}</option>
        <option value="d">{t('areq.unit.days')}</option>
      </select>
    </>
  );
}

/** The durations asked most: « root on srv-web for 2 hours ». */
const QUICK: readonly [number, Unit][] = [[1, 'h'], [2, 'h'], [4, 'h'], [8, 'h'], [1, 'd']];

/** Asks for access to one account: the server searches what may be asked. */
function NewRequest({ org, onDone }: { org: string; onDone: (r?: AccessRequest) => void }) {
  const t = useT();
  const { create } = useRequestActions(org);
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useRequestTargets(org, q);
  const [account, setAccount] = useState<RequestableAccount | undefined>();
  const [actions, setActions] = useState<PolicyAction[]>(['connect']);
  const [amount, setAmount] = useState('4');
  const [unit, setUnit] = useState<Unit>('h');
  const [start, setStart] = useState('');
  const [reason, setReason] = useState('');
  const options = (found.data?.items ?? []).map((a) => ({ id: a.id, label: target(a) }));
  if (account && !options.some((o) => o.id === account.id)) options.push({ id: account.id, label: target(account) });
  const minutes = Math.round(Number(amount) * UNIT_MINUTES[unit]);
  const durationOK = Number.isFinite(minutes) && minutes >= 15 && minutes <= MAX_REQUEST_MINUTES;
  const ready = account !== undefined && actions.length > 0 && durationOK && reason.trim() !== '';
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!account || !ready) return;
    const startsAt = fromLocalInput(start);
    create.mutate(
      { account_id: account.id, actions: ACTIONS.filter((a) => actions.includes(a)), duration_minutes: minutes, reason: reason.trim(), ...(startsAt ? { starts_at: startsAt } : {}) },
      { onSuccess: onDone },
    );
  };
  return (
    <form onSubmit={submit} aria-label={t('areq.new')} className="form">
      <div className="full sec">
        <b>{t('areq.new')}</b>
      </div>
      <label htmlFor="areq-account" className="d">
        {t('areq.account')}
      </label>
      <Combo
        id="areq-account"
        label={t('areq.account')}
        options={options}
        placeholder={t('areq.searchAccount')}
        onSearch={setText}
        truncated={Boolean(found.data?.next_cursor)}
        onPick={(id) => { setAccount(found.data?.items.find((a) => a.id === id) ?? account); }}
        {...(account ? { value: account.id } : {})}
      />
      {found.data && found.data.items.length === 0 && q === '' && <p className="full f">{t('areq.nothingRequestable')}</p>}
      <span className="d" id="areq-actions">
        {t('areq.actions')}
      </span>
      <span className="checks" role="group" aria-labelledby="areq-actions">
        {ACTIONS.map((a) => (
          <label key={a} className="check">
            <input
              type="checkbox"
              checked={actions.includes(a)}
              onChange={(e) => { setActions((cur) => (e.target.checked ? [...cur, a] : cur.filter((x) => x !== a))); }}
            />
            {t(`action.${a}`)}
          </label>
        ))}
      </span>
      <label htmlFor="areq-duration" className="d">
        {t('areq.duration')}
      </label>
      <span>
        <DurationInput id="areq-duration" amount={amount} unit={unit} onAmount={setAmount} onUnit={setUnit} />{' '}
        <span role="group" aria-label={t('areq.quick')}>
          {QUICK.map(([n, u]) => (
            <button
              key={`${String(n)}${u}`}
              type="button"
              className={`btn${amount === String(n) && unit === u ? ' on' : ''}`}
              aria-pressed={amount === String(n) && unit === u}
              onClick={() => { setAmount(String(n)); setUnit(u); }}
            >
              {n} {t(`areq.unit.${u}`)}
            </button>
          ))}
        </span>
      </span>
      {!durationOK && (
        <p className="full callout bad" role="alert">
          {t('areq.durationRange')}
        </p>
      )}
      <label htmlFor="areq-start" className="d">
        {t('areq.startsAt')}
      </label>
      <input id="areq-start" className="box" type="datetime-local" value={start} onChange={(e) => { setStart(e.target.value); }} />
      <p className="full f">{t('areq.startsAtNote')}</p>
      <label htmlFor="areq-reason" className="d">
        {t('areq.reason')}
      </label>
      <textarea id="areq-reason" className="box" rows={3} required maxLength={1000} value={reason} onChange={(e) => { setReason(e.target.value); }} />
      {create.isError && (
        <div className="full">
          <ErrorLine error={create.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={!ready || create.isPending}>
          {t('areq.send')} ↵
        </button>
        <button className="btn" type="button" onClick={() => { onDone(); }}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** One request: who asked what, each stage and its decisions, and what the caller may do. */
function RequestDetail({ org, request, entitled, onClose }: { org: string; request: AccessRequest; entitled: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const minutes = useMinutes();
  const act = useRequestActions(org);
  const [comment, setComment] = useState('');
  const [confirm, setConfirm] = useState<'revoke' | 'cancel' | null>(null);
  const { duration, startsAt } = inForce(request);
  const asked = inUnit(duration);
  const [amount, setAmount] = useState(asked.amount);
  const [unit, setUnit] = useState<Unit>(asked.unit);
  const [start, setStart] = useState(toLocalInput(startsAt));
  // Another approver changed them: the fields follow.
  const current = `${String(duration)} ${startsAt ?? ''}`;
  const [shown, setShown] = useState(current);
  if (shown !== current) {
    setShown(current);
    setAmount(asked.amount);
    setUnit(asked.unit);
    setStart(toLocalInput(startsAt));
  }
  const max = request.max_duration_minutes ?? duration;
  const given = Math.round(Number(amount) * UNIT_MINUTES[unit]);
  const givenOK = Number.isFinite(given) && given >= 15 && given <= max;
  const moved = start !== toLocalInput(startsAt);
  const changed = given !== duration || moved;
  const needsReason = changed && comment.trim() === '';
  const approve = () => {
    act.approve.mutate({
      id: request.id,
      comment: comment.trim(),
      ...seen(request),
      ...(given !== duration ? { duration_minutes: given } : {}),
      // Emptied: as soon as it is approved.
      ...(moved ? { starts_at: fromLocalInput(start) ?? new Date().toISOString() } : {}),
    }, { onSuccess: () => { setComment(''); } });
  };
  const busy = act.approve.isPending || act.deny.isPending || act.cancel.isPending || act.revoke.isPending;
  const error = act.approve.error ?? act.deny.error ?? act.cancel.error ?? act.revoke.error;
  const r = request;
  const title = t('areq.detailTitle', { target: target(r.account) });
  return (
    <section aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b> <RequestStatus status={r.status} />
      </div>
      <span className="d">{t('areq.requester')}</span>
      <span>{r.requester.name}</span>
      <span className="d">{t('areq.asked')}</span>
      <span>
        {r.actions.map((a) => t(`action.${a}`)).join(', ')} · {minutes(r.duration_minutes)}
        {r.starts_at && ` · ${t('areq.fromAt', { at: fmt.dateTime(r.starts_at) })}`}
      </span>
      {(r.adjusted_duration_minutes !== undefined || r.adjusted_starts_at !== undefined) && (
        <>
          <span className="d">{t('areq.adjusted')}</span>
          <span>
            {minutes(duration)}
            {startsAt && ` · ${t('areq.fromAt', { at: fmt.dateTime(startsAt) })}`}
          </span>
        </>
      )}
      <span className="d">{t('areq.reason')}</span>
      <span className="pre">{r.reason}</span>
      <span className="d">{t('areq.workflow')}</span>
      <span>{r.workflow.name}</span>
      <span className="d">{t('areq.created')}</span>
      <span>
        {fmt.stamp(r.created_at)}
        {r.status === 'pending' && ` · ${t('areq.expiresAt', { at: fmt.dateTime(r.expires_at) })}`}
      </span>
      {r.valid_from && r.valid_until && (
        <>
          <span className="d">{t('areq.validity')}</span>
          <span>{t('areq.validRange', { from: fmt.dateTime(r.valid_from), until: fmt.dateTime(r.valid_until) })}</span>
        </>
      )}
      {r.ended_by && (
        <>
          <span className="d">{t('areq.endedBy')}</span>
          <span>
            {r.ended_by.name}
            {r.end_comment && ` · ${r.end_comment}`}
          </span>
        </>
      )}

      <div className="full sec">
        <b>{t('areq.stages')}</b>
      </div>
      <ol className="full stages">
        {r.stages.map((s, i) => (
          <li key={i} aria-current={r.current_stage === i ? 'step' : undefined}>
            <b>{s.name}</b> <span className="f">{t('areq.stageNeeds', { n: s.required })}</span>{' '}
            <span className={`st ${s.status === 'approved' ? 'st-go' : s.status === 'denied' ? 'st-red' : s.status === 'pending' ? 'st-amb' : 'st-off'}`}>
              {t(`areq.stage.${s.status}` as Key)}
            </span>
            {s.decisions.length > 0 && (
              <ul>
                {s.decisions.map((d) => (
                  <li key={d.user.id + d.at}>
                    {t(d.decision === 'approve' ? 'areq.approvedBy' : 'areq.deniedBy', { user: d.user.name, at: fmt.dateTime(d.at) })}
                    {d.duration_minutes !== undefined && ` · ${minutes(d.duration_minutes)}`}
                    {d.starts_at && ` · ${t('areq.fromAt', { at: fmt.dateTime(d.starts_at) })}`}
                    {d.comment && <span className="f"> · {d.comment}</span>}
                  </li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ol>

      {r.can_approve && entitled && (
        <>
          <label htmlFor="areq-give" className="d">
            {t('areq.give')}
          </label>
          <span>
            <DurationInput id="areq-give" amount={amount} unit={unit} onAmount={setAmount} onUnit={setUnit} />{' '}
            <span className="f">{t('areq.atMost', { max: minutes(max) })}</span>
          </span>
          {!givenOK && (
            <p className="full callout bad" role="alert">
              {t('areq.giveRange', { max: minutes(max) })}
            </p>
          )}
          <span className="d">
            <label htmlFor="areq-give-start">{t('areq.startsAt')}</label> <Info text={t('areq.startsAtNote')} />
          </span>
          <input id="areq-give-start" className="box" type="datetime-local" value={start} onChange={(e) => { setStart(e.target.value); }} />
        </>
      )}
      {(r.can_approve || r.can_revoke) && (
        <>
          <label htmlFor="areq-comment" className="d">
            {t(changed && r.can_approve ? 'areq.reason' : 'areq.comment')}
          </label>
          <textarea id="areq-comment" className="box" rows={2} maxLength={1000} value={comment} onChange={(e) => { setComment(e.target.value); }} />
        </>
      )}
      {r.can_approve && !entitled && <p className="full f">{t('areq.readOnlyApprove')}</p>}
      {error && (
        <div className="full">
          <ErrorLine error={error} />
        </div>
      )}
      <div className="full actions">
        {r.can_approve && entitled && (
          <>
            <button
              className="btn pri"
              type="button"
              disabled={busy || !givenOK || needsReason}
              title={needsReason ? t('areq.changeNeedsReason') : undefined}
              onClick={approve}
            >
              {t('areq.approve')}
            </button>
            <button
              className="btn kill"
              type="button"
              disabled={busy || comment.trim() === ''}
              title={comment.trim() === '' ? t('areq.denyNeedsComment') : undefined}
              onClick={() => { act.deny.mutate({ id: r.id, comment: comment.trim() }); }}
            >
              {t('areq.deny')}
            </button>
          </>
        )}
        {r.can_cancel && (
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => {
              if (confirm !== 'cancel') setConfirm('cancel');
              else act.cancel.mutate({ id: r.id });
            }}
          >
            {confirm === 'cancel' ? t('areq.cancelConfirm') : t('areq.cancel')}
          </button>
        )}
        {r.can_revoke && (
          <button
            className="btn kill"
            type="button"
            disabled={busy}
            onClick={() => {
              if (confirm !== 'revoke') setConfirm('revoke');
              else act.revoke.mutate({ id: r.id, comment: comment.trim() });
            }}
          >
            {confirm === 'revoke' ? t('areq.revokeConfirm') : t('areq.revoke')}
          </button>
        )}
        <button className="btn" type="button" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
    </section>
  );
}

/** The caller's requests, the ones waiting on them, and every request for those who read them all. */
export function AccessRequestsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const minutes = useMinutes();
  const { org, orgs, setOrg, permissions } = useSession();
  const orgId = org?.id ?? '';
  // A link from Slack, Teams or an e-mail (premium ADR-0010):
  // /requests?org=…&request=… opens the request in its organization.
  const [params, setParams] = useSearchParams();
  const linkedOrg = params.get('org');
  const linked = params.get('request');
  const module = useAccessWorkflow();
  const entitled = module?.entitled ?? false;
  const readsAll = permissions.has('access_requests:read');
  const [view, setView] = useState<RequestView>('mine');
  const [status, setStatus] = useState<AccessRequestStatus | ''>('');
  const [asking, setAsking] = useState(params.has('new'));
  const [picked, setOpen] = useState<string | null>(null);
  const open = picked ?? linked;
  const switching = linkedOrg !== null && linkedOrg !== orgId && orgs.some((o) => o.id === linkedOrg);
  useEffect(() => {
    if (switching) setOrg(linkedOrg);
  }, [switching, linkedOrg, setOrg]);
  const close = () => {
    setOpen(null);
    if (linked) setParams({}, { replace: true });
  };
  const list = useAccessRequests(orgId, view, status, module !== undefined);
  const waiting = useAccessRequests(orgId, 'to_approve', '', module !== undefined);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const toApprove = waiting.data?.pages.flatMap((p) => p.items).length ?? 0;
  // The open request comes from the list, so a decision shows at once.
  const listed = open ? items.find((r) => r.id === open) : undefined;
  const one = useAccessRequest(orgId, open ?? '', open !== null && !listed && !switching && module !== undefined && !list.isPending);
  const shown = listed ?? (one.data?.id === open ? one.data : undefined);
  const views: { id: RequestView; label: string }[] = [
    { id: 'mine', label: t('areq.view.mine') },
    { id: 'to_approve', label: `${t('areq.view.toApprove')}${toApprove ? ` ${String(toApprove)}${waiting.hasNextPage ? '+' : ''}` : ''}` },
    ...(readsAll ? [{ id: 'all' as const, label: t('areq.view.all') }] : []),
  ];

  if (!module) {
    return (
      <>
        <div className="head">
          <h1>{t('areq.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{t('areq.notAvailable')}</p>
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head">
        <h1>{t('areq.title')}</h1>
        <span className="d">{t('areq.subtitle')}</span>
        {entitled && !asking && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setAsking(true); setOpen(null); }}>
              + {t('areq.new')}
            </button>
          </span>
        )}
      </div>
      {!entitled && (
        <div className="pad">
          <p className="callout">{t('areq.readOnly')}</p>
        </div>
      )}
      {asking && (
        <div className="pn">
          <NewRequest
            org={orgId}
            onDone={(r) => {
              setAsking(false);
              if (r) {
                setView('mine');
                setStatus('');
                setOpen(r.id);
              }
            }}
          />
        </div>
      )}
      {shown && (
        <div className="pn">
          <RequestDetail key={shown.id} org={orgId} request={shown} entitled={entitled} onClose={close} />
        </div>
      )}
      {open && !shown && one.isError && (
        <div className="pad">
          <p className="callout bad" role="alert">{t('areq.notFound')}</p>
        </div>
      )}
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('areq.view')}>
          {views.map((v) => (
            <button key={v.id} type="button" className={`tab${v.id === view ? ' on' : ''}`} aria-pressed={v.id === view} onClick={() => { setView(v.id); setOpen(null); }}>
              {v.label}
            </button>
          ))}
        </span>
        <label>
          <span className="d">{t('areq.statusFilter')} </span>
          <select className="box" value={status} onChange={(e) => { setStatus(e.target.value as AccessRequestStatus | ''); }}>
            <option value="">{t('areq.anyStatus')}</option>
            {REQUEST_STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(`areq.status.${s}` as Key)}
              </option>
            ))}
          </select>
        </label>
      </div>
      {list.isError && <ErrorLine error={list.error} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('areq.state')}</th>
                <th>{t('areq.account')}</th>
                <th>{t('areq.requester')}</th>
                <th>{t('areq.asked')}</th>
                <th>{t('areq.stage')}</th>
                <th>{t('areq.created')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t(view === 'to_approve' ? 'areq.noneToApprove' : 'areq.none')}
                  </td>
                </tr>
              )}
              {items.map((r) => {
                const stage = r.current_stage !== undefined ? r.stages[r.current_stage] : undefined;
                return (
                  <tr key={r.id} className={`row${open === r.id ? ' sel' : ''}`} onClick={() => { setOpen(r.id); setAsking(false); }}>
                    <td>
                      <RequestStatus status={r.status} />
                    </td>
                    <td>
                      <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setOpen(r.id); setAsking(false); }}>
                        {target(r.account)}
                      </button>
                    </td>
                    <td>{r.requester.name}</td>
                    <td className="d">
                      {r.actions.map((a) => t(`action.${a}`)).join(', ')} · {minutes(r.duration_minutes)}
                    </td>
                    <td className="d">
                      {stage ? `${stage.name} (${String((r.current_stage ?? 0) + 1)}/${String(r.stages.length)})` : r.valid_until && r.status === 'approved' ? t('areq.until', { at: fmt.dateTime(r.valid_until) }) : '—'}
                    </td>
                    <td className="d">{fmt.dateTime(r.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.hasNextPage && (
            <p className="pad">
              <button type="button" className="btn" disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
                {t('areq.more')}
              </button>
            </p>
          )}
        </div>
      )}
    </>
  );
}
