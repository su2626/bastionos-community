// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import {
  addressList,
  useMailOutbox,
  useNotificationRules,
  useResetNotificationRule,
  useSetNotificationRule,
  validAddress,
  type NotificationRule,
} from '../lib/mail';
import { useSession } from '../lib/session';

/*
 * E-mail notifications (ADR-0157): for each event, who of the
 * organization is told. The administrators of the security events, the
 * reviewers of the requests waiting for them, the users of their own
 * access; and named addresses. Sent through the installation's relay.
 */

const GROUPS: NotificationRule['group'][] = ['security', 'approvals', 'user'];

function RuleRow({ org, rule, editable }: { org: string; rule: NotificationRule; editable: boolean }) {
  const t = useT();
  const save = useSetNotificationRule(org);
  const reset = useResetNotificationRule(org);
  const [enabled, setEnabled] = useState(rule.enabled);
  const [toSubject, setToSubject] = useState(rule.to_subject);
  const [toReviewers, setToReviewers] = useState(rule.to_reviewers);
  const [toAdmins, setToAdmins] = useState(rule.to_admins);
  const [text, setText] = useState(rule.addresses.join(', '));
  const list = addressList(text);
  const bad = list.filter((a) => !validAddress(a));
  const valid = bad.length === 0 && list.length <= 20;
  const changed =
    enabled !== rule.enabled ||
    toSubject !== rule.to_subject ||
    toReviewers !== rule.to_reviewers ||
    toAdmins !== rule.to_admins ||
    list.join(',') !== rule.addresses.join(',');
  const name = t(`notif.event.${rule.event}` as Key);
  return (
    <tr>
      <td>
        <label className="check">
          <input type="checkbox" checked={enabled} disabled={!editable} aria-label={name} onChange={(e) => { setEnabled(e.target.checked); }} />
          <span className={enabled ? 'b' : 'd'}>{name}</span>
        </label>
      </td>
      <td>
        <span className="checks">
          {rule.subject_allowed && (
            <label className="check">
              <input type="checkbox" checked={toSubject} disabled={!editable || !enabled} onChange={(e) => { setToSubject(e.target.checked); }} />
              {t('notif.toSubject')}
            </label>
          )}
          {rule.reviewers_allowed && (
            <label className="check">
              <input type="checkbox" checked={toReviewers} disabled={!editable || !enabled} onChange={(e) => { setToReviewers(e.target.checked); }} />
              {t('notif.toReviewers')}
            </label>
          )}
          <label className="check">
            <input type="checkbox" checked={toAdmins} disabled={!editable || !enabled} onChange={(e) => { setToAdmins(e.target.checked); }} />
            {t('notif.toAdmins')}
          </label>
        </span>
      </td>
      <td>
        <input
          className="box"
          aria-label={t('notif.addressesOf', { event: name })}
          placeholder="soc@corp.example"
          disabled={!editable || !enabled}
          aria-invalid={!valid}
          value={text}
          onChange={(e) => { setText(e.target.value); }}
        />
        {bad.length > 0 && <span className="bad">{t('notif.badAddress', { v: bad.join(', ') })}</span>}
        {(rule.users.length > 0 || rule.groups.length > 0) && (
          <span className="f">{t('notif.more', { users: String(rule.users.length), groups: String(rule.groups.length) })}</span>
        )}
        {(save.isError || reset.isError) && <ErrorLine error={save.error ?? reset.error} />}
      </td>
      {editable && (
        <td className="r">
          <button
            type="button"
            className="btn pri"
            disabled={!changed || !valid || save.isPending}
            onClick={() => {
              save.mutate({
                event: rule.event,
                body: { enabled, to_subject: toSubject, to_reviewers: toReviewers, to_admins: toAdmins, users: rule.users, groups: rule.groups, addresses: list },
              });
            }}
          >
            {t('common.save')}
          </button>{' '}
          {rule.custom && (
            <button type="button" className="btn" disabled={reset.isPending} onClick={() => { reset.mutate(rule.event); }}>
              {t('notif.reset')}
            </button>
          )}
        </td>
      )}
    </tr>
  );
}

function Outbox({ org }: { org: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const q = useMailOutbox(org);
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorLine error={q.error} />;
  return (
    <div className="wrap">
      <div className="sec"><b>{t('notif.outbox')}</b></div>
      <table aria-label={t('notif.outbox')}>
        <thead>
          <tr>
            <th>{t('notif.when')}</th>
            <th>{t('notif.to')}</th>
            <th>{t('notif.subject')}</th>
            <th>{t('notif.status')}</th>
          </tr>
        </thead>
        <tbody>
          {q.data.items.length === 0 && (
            <tr><td colSpan={4} className="d">{t('notif.noMail')}</td></tr>
          )}
          {q.data.items.map((m) => (
            <tr key={m.id}>
              <td>{fmt.dateTime(m.created_at)}</td>
              <td>{m.recipient}</td>
              <td>{m.subject}</td>
              <td>
                <span className={m.status === 'sent' ? 'go' : m.status === 'failed' ? 'bad' : 'd'}>{t(`notif.st.${m.status}`)}</span>
                {m.error && <span className="f"> {m.error}</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function NotificationsPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const editable = permissions.has('organization:update') || permissions.has('installation:organizations:write');
  const q = useNotificationRules(orgId);
  return (
    <>
      <div className="head">
        <h1>{t('notif.title')}</h1>
      </div>
      {q.isPending && <Loading />}
      {q.isError && <ErrorLine error={q.error} />}
      {q.data && (
        <>
          {!q.data.smtp_enabled && (
            <div className="pad">
              <p className="callout">
                {t('notif.smtpOff')}{' '}
                {permissions.has('installation:system:read') && <Link to="/settings?s=mail">{t('notif.smtpLink')}</Link>}
              </p>
            </div>
          )}
          {GROUPS.map((g) => (
            <div className="wrap" key={g}>
              <div className="sec"><b>{t(`notif.group.${g}`)}</b></div>
              <table aria-label={t(`notif.group.${g}`)}>
                <thead>
                  <tr>
                    <th>{t('notif.event')}</th>
                    <th>{t('notif.who')}</th>
                    <th>{t('notif.addresses')}</th>
                    {editable && <th />}
                  </tr>
                </thead>
                <tbody>
                  {q.data.items
                    .filter((r) => r.group === g)
                    .map((r) => (
                      // Remounted when the stored rule changes, so the row starts from it.
                      <RuleRow key={`${r.event}-${r.updated_at ?? 'default'}-${String(r.custom)}`} org={orgId} rule={r} editable={editable} />
                    ))}
                </tbody>
              </table>
            </div>
          ))}
          <Outbox org={orgId} />
        </>
      )}
    </>
  );
}
