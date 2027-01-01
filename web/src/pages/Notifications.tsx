// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { IconBtn } from '../components/Icon';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import {
  addressList,
  useMailOutbox,
  useNotificationRules,
  useResetNotificationRule,
  useSaveNotificationRules,
  validAddress,
  type NotificationEvent,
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

interface Draft {
  enabled: boolean;
  to_subject: boolean;
  to_reviewers: boolean;
  to_admins: boolean;
  /** The other addresses, as typed. */
  text: string;
}
type Recipient = 'to_subject' | 'to_reviewers' | 'to_admins';

/** One column each, the same for every group, so that the boxes line up down the page. */
const RECIPIENTS: { field: Recipient; label: Key; allowed: (r: NotificationRule) => boolean }[] = [
  { field: 'to_subject', label: 'notif.toSubject', allowed: (r) => r.subject_allowed },
  { field: 'to_reviewers', label: 'notif.toReviewers', allowed: (r) => r.reviewers_allowed },
  { field: 'to_admins', label: 'notif.toAdmins', allowed: () => true },
];

const stored = (r: NotificationRule): Draft => ({
  enabled: r.enabled, to_subject: r.to_subject, to_reviewers: r.to_reviewers, to_admins: r.to_admins, text: r.addresses.join(', '),
});

const differs = (r: NotificationRule, d: Draft) =>
  d.enabled !== r.enabled ||
  RECIPIENTS.some(({ field }) => d[field] !== r[field]) ||
  addressList(d.text).join(',') !== r.addresses.join(',');

const badAddresses = (d: Draft) => addressList(d.text).filter((a) => !validAddress(a));
const valid = (d: Draft) => badAddresses(d).length === 0 && addressList(d.text).length <= 20;

function Addresses({ rule, draft, name, editable, onChange }: { rule: NotificationRule; draft: Draft; name: string; editable: boolean; onChange: (text: string) => void }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const list = addressList(draft.text);
  const bad = badAddresses(draft);
  const label = t('notif.addressesOf', { event: name });
  // An address to correct keeps its field.
  const editing = editable && draft.enabled && (open || !valid(draft));
  return (
    <>
      <span className="addr">
        {editing ? (
          <input
            className="box"
            aria-label={label}
            placeholder="soc@corp.example"
            autoFocus={open}
            aria-invalid={!valid(draft)}
            value={draft.text}
            onChange={(e) => { onChange(e.target.value); }}
            onBlur={() => { setOpen(false); }}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === 'Escape') setOpen(false); }}
          />
        ) : (
          <>
            {list.length > 0 && <span className={`list${draft.enabled ? '' : ' d'}`} title={list.join(', ')}>{list.join(', ')}</span>}
            {editable && <IconBtn id={list.length > 0 ? 'edit' : 'plus'} label={label} disabled={!draft.enabled} onClick={() => { setOpen(true); }} />}
          </>
        )}
      </span>
      {bad.length > 0 && <span className="bad">{t('notif.badAddress', { v: bad.join(', ') })}</span>}
      {(rule.users.length > 0 || rule.groups.length > 0) && (
        <span className="f">{t('notif.more', { users: String(rule.users.length), groups: String(rule.groups.length) })}</span>
      )}
    </>
  );
}

function Rules({ org, items, editable }: { org: string; items: NotificationRule[]; editable: boolean }) {
  const t = useT();
  const save = useSaveNotificationRules(org);
  const reset = useResetNotificationRule(org);
  // What was changed and not saved yet, by event.
  const [drafts, setDrafts] = useState<Partial<Record<NotificationEvent, Draft>>>({});
  const draftOf = (r: NotificationRule) => drafts[r.event] ?? stored(r);
  const changed = items.filter((r) => differs(r, draftOf(r)));
  const nameOf = (event: NotificationEvent) => t(`notif.event.${event}` as Key);
  const busy = save.isPending || reset.isPending;
  const set = (r: NotificationRule, part: Partial<Draft>) => { setDrafts((d) => ({ ...d, [r.event]: { ...(d[r.event] ?? stored(r)), ...part } })); };
  const forget = (events: NotificationEvent[]) => {
    setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => !events.includes(k as NotificationEvent))));
  };
  const submit = () => {
    const rules = changed.map((r) => {
      const { text, ...choices } = draftOf(r);
      return { event: r.event, body: { ...choices, users: r.users, groups: r.groups, addresses: addressList(text) } };
    });
    save.mutate(rules, {
      onSuccess: (failed) => { forget(rules.map((r) => r.event).filter((e) => !failed.some((f) => f.event === e))); },
    });
  };
  return (
    <>
      <div className="wrap">
        <table className="notif" aria-label={t('notif.title')}>
          <thead>
            <tr>
              <th>{t('notif.event')}</th>
              {RECIPIENTS.map((c) => <th key={c.field}>{t(c.label)}</th>)}
              <th className="grow">{t('notif.addresses')}</th>
              {editable && <th />}
            </tr>
          </thead>
          {GROUPS.map((g) => (
            <tbody key={g}>
              <tr>
                <th scope="rowgroup" colSpan={editable ? 6 : 5}><span>{t(`notif.group.${g}`)}</span></th>
              </tr>
              {items.filter((r) => r.group === g).map((r) => {
                const d = draftOf(r);
                const name = nameOf(r.event);
                return (
                  <tr key={r.event}>
                    <td>
                      <label className="check">
                        <input type="checkbox" checked={d.enabled} disabled={!editable || busy} onChange={(e) => { set(r, { enabled: e.target.checked }); }} />
                        <span className={d.enabled ? undefined : 'd'}>{name}</span>
                      </label>
                    </td>
                    {RECIPIENTS.map((c) => (
                      <td key={c.field}>
                        {c.allowed(r) && (
                          <input
                            type="checkbox"
                            aria-label={`${name} : ${t(c.label)}`}
                            checked={d[c.field]}
                            disabled={!editable || busy || !d.enabled}
                            onChange={(e) => { set(r, { [c.field]: e.target.checked }); }}
                          />
                        )}
                      </td>
                    ))}
                    <td><Addresses rule={r} draft={d} name={name} editable={editable && !busy} onChange={(text) => { set(r, { text }); }} /></td>
                    {editable && (
                      <td className="r">
                        {r.custom && (
                          <IconBtn id="reload" label={t('notif.reset')} disabled={busy} onClick={() => { reset.mutate(r.event, { onSuccess: () => { forget([r.event]); } }); }} />
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          ))}
        </table>
      </div>
      {reset.isError && <ErrorLine error={reset.error} />}
      {save.data?.map((f) => (
        <div key={f.event}>
          <b>{nameOf(f.event)}</b> <ErrorLine error={f.error} />
        </div>
      ))}
      {changed.length > 0 && (
        <div className="savebar" role="group" aria-label={t('wfd.unsaved')}>
          <span className="d">{t('wfd.unsaved')}</span>
          <span className="actions">
            <button type="button" className="btn" disabled={busy} onClick={() => { setDrafts({}); save.reset(); }}>{t('common.cancel')}</button>
            <button type="button" className="btn pri" disabled={busy || !changed.every((r) => valid(draftOf(r)))} onClick={submit}>{t('common.save')}</button>
          </span>
        </div>
      )}
    </>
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
          <Rules key={orgId} org={orgId} items={q.data.items} editable={editable} />
          <Outbox org={orgId} />
        </>
      )}
    </>
  );
}
