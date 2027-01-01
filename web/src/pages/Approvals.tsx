// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ReviewDeletion } from '../components/AssetDeletion';
import { ErrorLine, Loading } from '../components/ui';
import { inForce, seen, formatMinutes, useAccessRequests, useAccessWorkflow, useRequestActions } from '../lib/accessRequests';
import { useDecideReview, useCommandReviews } from '../lib/commandReviews';
import { useCompliance, useMyReviews } from '../lib/compliance';
import { useDecideConnection, useConnectionReviews } from '../lib/connectionReviews';
import { useConnections } from '../lib/connections';
import { useDeletionRequests } from '../lib/deletionRequests';
import { useDateFormat, useT } from '../lib/i18n';
import { useCanMonitor } from '../lib/live';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { useDecideSignIn, useSignInReviews } from '../lib/signIn';

/*
 * Everything that waits on the caller, on one page: the commands held at a
 * terminal and the connections to confirm first (someone is waiting, the
 * clock runs), then the access requests to approve, the asset deletions
 * and the access reviews with decisions left. Each line is decided here:
 * approve in one click (a deletion only after reading what goes), refuse
 * with a word of why. Beside them, for who reads sessions, the
 * sessions running now. The full lists, with past decisions, stay on their
 * own pages.
 */

/** Time left before a pending item ends, as m:ss, or h then min past an hour. */
function left(expires: string, now: number): string {
  const s = Math.max(0, Math.round((Date.parse(expires) - now) / 1000));
  if (s >= 3600) return `${String(Math.floor(s / 3600))} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}`;
  return `${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`;
}

/** Approve in one click; refuse asks why, in a line that opens under the item. */
function Decide({ busy, error, onApprove, onDeny }: { busy: boolean; error: unknown; onApprove: () => void; onDeny: (comment: string) => void }) {
  const t = useT();
  const [denying, setDenying] = useState(false);
  const [comment, setComment] = useState('');
  return (
    <div className="apv-do">
      {!denying ? (
        <>
          <button className="btn pri" type="button" disabled={busy} onClick={onApprove}>
            {t('apv.approve')}
          </button>
          <button className="btn" type="button" disabled={busy} onClick={() => { setDenying(true); }}>
            {t('apv.deny')}
          </button>
        </>
      ) : (
        <form
          className="apv-why"
          onSubmit={(e) => {
            e.preventDefault();
            if (comment.trim() !== '') onDeny(comment.trim());
          }}
        >
          <input className="box" aria-label={t('apv.why')} placeholder={t('apv.why')} value={comment} autoFocus onChange={(e) => { setComment(e.target.value); }} />
          <button className="btn kill" type="submit" disabled={busy || comment.trim() === ''}>
            {t('apv.denyNow')}
          </button>
          <button className="btn" type="button" onClick={() => { setDenying(false); setComment(''); }}>
            {t('common.cancel')}
          </button>
        </form>
      )}
      {error !== null && error !== undefined && <ErrorLine error={error} />}
    </div>
  );
}

/** One thing to decide: what, for whom, on what, how long it has left. */
function Item({ what, who, detail, clock, urgent, children }: { what: ReactNode; who: string; detail: ReactNode; clock: string; urgent?: boolean; children: ReactNode }) {
  return (
    <li className="apv-item">
      <div className="apv-what">{what}</div>
      <div className="apv-who">
        <b>{who}</b> <span className="d">{detail}</span>
      </div>
      <span className={`apv-clock num${urgent ? ' hi' : ' d'}`}>{clock}</span>
      {children}
    </li>
  );
}

function Group({ title, to, n, children }: { title: Key; to: string; n: number; children: ReactNode }) {
  const t = useT();
  return (
    <section className="pn apv-group" aria-label={t(title)}>
      <div className="sec">
        <b>{t(title)}</b> <span className="num hi">{n}</span>
        <Link className="r d" to={to}>
          {t('apv.history')} →
        </Link>
      </div>
      <ul>{children}</ul>
    </section>
  );
}

export function ApprovalsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const id = org?.id ?? '';
  const workflow = useAccessWorkflow() !== undefined;
  const recert = useCompliance() !== undefined;
  const readsSessions = permissions.has('sessions:read');
  // Watching a session live is SSH only, for who may monitor.
  const canMonitor = useCanMonitor();

  const commands = useCommandReviews(id, 'to_review', '');
  const connections = useConnectionReviews(id, 'to_review', '');
  const signIns = useSignInReviews('to_review', '');
  const deletions = useDeletionRequests(id, 'to_review', '');
  const [examined, setExamined] = useState<string | null>(null);
  const requests = useAccessRequests(id, 'to_approve', '', workflow);
  const reviews = useMyReviews(id, recert);
  const live = useConnections(id, true, undefined, 20, readsSessions);

  const decideCommand = useDecideReview(id);
  const decideConnection = useDecideConnection(id);
  const decideSignIn = useDecideSignIn();
  const act = useRequestActions(id);

  const cmd = (commands.data?.pages.flatMap((p) => p.items) ?? []).filter((r) => r.status === 'pending');
  const cnx = (connections.data?.pages.flatMap((p) => p.items) ?? []).filter((r) => r.status === 'pending');
  const sgn = (signIns.data?.pages.flatMap((p) => p.items) ?? []).filter((r) => r.status === 'pending');
  const req = requests.data?.pages.flatMap((p) => p.items) ?? [];
  const del = deletions.data?.pages.flatMap((p) => p.items) ?? [];
  const examining = del.find((r) => r.id === examined);
  const rev = (reviews.data?.items ?? []).filter((r) => r.pending > 0);
  const now = Math.max(commands.dataUpdatedAt, connections.dataUpdatedAt, signIns.dataUpdatedAt);
  const total = cmd.length + cnx.length + sgn.length + req.length + del.length + rev.length;
  const loading = commands.isPending || connections.isPending || signIns.isPending || deletions.isPending;
  const minutes = (m: number) => formatMinutes(m, { d: t('areq.unit.d'), h: t('areq.unit.h'), min: t('areq.unit.min') });
  const sessions = readsSessions ? (live.data?.items ?? []).filter((c) => c.status === 'active') : [];

  return (
    <>
      <div className="head">
        <h1>{t('cls.approvals')}</h1>
        {!loading && <span className="d">{total === 0 ? t('apv.nothing') : t('apv.count', { n: total })}</span>}
      </div>
      {[commands, connections, signIns, requests, deletions].map((q, i) => q.isError && <ErrorLine key={i} error={q.error} />)}
      <div className={`apv${readsSessions ? ' with-side' : ''}`}>
        <div className="apv-main">
          {loading && <Loading />}
          {!loading && total === 0 && <p className="pn d apv-empty">{t('apv.empty')}</p>}

          {cmd.length > 0 && (
            <Group title="apv.commands" to="/command-reviews" n={cmd.length}>
              {cmd.map((r) => (
                <Item
                  key={r.id}
                  what={<code className="mono apv-cmd">{r.command}</code>}
                  who={r.username}
                  detail={`${r.account_username}@${r.asset_name} · ${r.policy.name}`}
                  clock={left(r.expires_at, now)}
                  urgent
                >
                  {r.may_decide && (
                    <Decide
                      busy={decideCommand.isPending}
                      error={decideCommand.variables?.id === r.id ? decideCommand.error : null}
                      onApprove={() => { decideCommand.mutate({ id: r.id, approve: true, comment: '' }); }}
                      onDeny={(comment) => { decideCommand.mutate({ id: r.id, approve: false, comment }); }}
                    />
                  )}
                </Item>
              ))}
            </Group>
          )}

          {cnx.length > 0 && (
            <Group title="apv.connections" to="/sign-in-reviews" n={cnx.length}>
              {cnx.map((r) => (
                <Item
                  key={r.id}
                  what={
                    <>
                      {r.protocol.toUpperCase()} <b>{r.account_username}@{r.asset_name}</b>
                    </>
                  }
                  who={r.display_name ?? r.username}
                  detail={r.client_address}
                  clock={left(r.expires_at, now)}
                  urgent
                >
                  {r.may_decide && (
                    <Decide
                      busy={decideConnection.isPending}
                      error={decideConnection.variables?.id === r.id ? decideConnection.error : null}
                      onApprove={() => { decideConnection.mutate({ id: r.id, approve: true, comment: '' }); }}
                      onDeny={(comment) => { decideConnection.mutate({ id: r.id, approve: false, comment }); }}
                    />
                  )}
                </Item>
              ))}
            </Group>
          )}

          {sgn.length > 0 && (
            <Group title="apv.signIns" to="/sign-in-reviews" n={sgn.length}>
              {sgn.map((r) => (
                <Item
                  key={r.id}
                  what={
                    <>
                      {t(`sir.client.${r.client}` as Key)} <span className="d">· {r.method}</span>
                    </>
                  }
                  who={r.display_name ?? r.username}
                  detail={`${r.client_address} · ${r.rule_name}`}
                  clock={left(r.expires_at, now)}
                  urgent
                >
                  {r.may_decide && (
                    <Decide
                      busy={decideSignIn.isPending}
                      error={decideSignIn.variables?.id === r.id ? decideSignIn.error : null}
                      onApprove={() => { decideSignIn.mutate({ id: r.id, approve: true, comment: '' }); }}
                      onDeny={(comment) => { decideSignIn.mutate({ id: r.id, approve: false, comment }); }}
                    />
                  )}
                </Item>
              ))}
            </Group>
          )}

          {req.length > 0 && (
            <Group title="apv.requests" to="/requests" n={req.length}>
              {req.map((r) => (
                <Item
                  key={r.id}
                  what={
                    <>
                      <b>{r.account.username}@{r.account.asset_name}</b>{' '}
                      <span className="d">
                        {r.actions.map((a) => t(`action.${a}`)).join(', ')} · {minutes(inForce(r).duration)}
                        {inForce(r).startsAt && ` · ${t('areq.fromAt', { at: fmt.dateTime(inForce(r).startsAt ?? '') })}`}
                      </span>
                      {r.reason && <span className="apv-reason">« {r.reason} »</span>}
                    </>
                  }
                  who={r.requester.name}
                  detail={`${r.workflow.name} · ${fmt.stamp(r.created_at)}`}
                  clock={t('apv.until', { at: fmt.dateTime(r.expires_at) })}
                >
                  {r.can_approve && (
                    <Decide
                      busy={act.approve.isPending || act.deny.isPending}
                      error={act.approve.variables?.id === r.id ? act.approve.error : act.deny.variables?.id === r.id ? act.deny.error : null}
                      onApprove={() => { act.approve.mutate({ id: r.id, ...seen(r) }); }}
                      onDeny={(comment) => { act.deny.mutate({ id: r.id, comment }); }}
                    />
                  )}
                </Item>
              ))}
            </Group>
          )}

          {del.length > 0 && (
            <Group title="dreq.title" to="/deletion-requests" n={del.length}>
              {del.map((r) => (
                <Item
                  key={r.id}
                  what={
                    <>
                      <b>{r.asset_name}</b> <span className="d">{t(r.history === 'erase' ? 'assets.del.erase' : 'assets.del.keep')}</span>
                      <span className="apv-reason">« {r.reason} »</span>
                    </>
                  }
                  who={r.requested_by_username}
                  detail={fmt.stamp(r.created_at)}
                  clock=""
                >
                  <div className="apv-do">
                    <button className="btn pri" type="button" onClick={() => { setExamined(r.id); }}>
                      {t('assets.del.examine')}
                    </button>
                  </div>
                </Item>
              ))}
            </Group>
          )}
          {examining && <ReviewDeletion org={id} request={examining} onClose={() => { setExamined(null); }} />}

          {rev.length > 0 && (
            <Group title="apv.reviews" to="/access-reviews" n={rev.length}>
              {rev.map((r) => (
                <Item
                  key={r.campaign.id}
                  what={<b>{r.campaign.name}</b>}
                  who={t('apv.decisionsLeft', { n: r.pending })}
                  detail={r.campaign.owner.name}
                  clock={t('apv.due', { at: fmt.date(r.campaign.due_at) })}
                >
                  <div className="apv-do">
                    <Link className="btn pri" to={`/access-reviews/${r.campaign.id}`}>
                      {t('apv.review')}
                    </Link>
                  </div>
                </Item>
              ))}
            </Group>
          )}
        </div>

        {readsSessions && (
          <section className="pn apv-side" aria-label={t('apv.live')}>
            <div className="sec">
              <b>{t('apv.live')}</b> <span className="num">{sessions.length}</span>
              <Link className="r d" to="/admin/sessions">
                {t('apv.allSessions')} →
              </Link>
            </div>
            {live.isError && <ErrorLine error={live.error} />}
            {live.data && sessions.length === 0 && <p className="d">{t('apv.noLive')}</p>}
            <ul>
              {sessions.map((c) => (
                <li key={c.id} className="apv-live">
                  <b>{c.username}</b>
                  <span className="d">
                    {c.protocol} · {c.account_username}@{c.asset_name}
                  </span>
                  <span className="num d">{c.started_at ? fmt.time(c.started_at) : ''}</span>
                  {canMonitor && c.protocol === 'ssh' && (
                    <Link className="link" to={`/admin/sessions/${c.id}/live`}>
                      {t('apv.watch')}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </>
  );
}
