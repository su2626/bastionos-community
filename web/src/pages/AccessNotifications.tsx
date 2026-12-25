// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Info } from '../components/Info';
import { useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import {
  DEFAULT_EVENTS,
  EVENTS,
  KINDS,
  parseRecipients,
  useDeleteChannel,
  useNotificationChannels,
  useSaveChannel,
  useTestChannel,
  validEmail,
  validWebhook,
  type NotificationChannel,
  type NotificationChannelInput,
  type NotificationEvent,
  type NotificationKind,
} from '../lib/accessNotifications';
import type { ApprovalWorkflow } from '../lib/accessRequests';
import { useDateFormat, useLang, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';

/*
 * Where access requests are told (premium ADR-0010): Slack, Teams, e-mail
 * or a signed webhook. Approving stays in the console: messages carry a
 * link to the request.
 */

function ChannelEditor({
  org,
  channel,
  workflows,
  onDone,
}: {
  org: string;
  channel?: NotificationChannel | undefined;
  workflows: ApprovalWorkflow[];
  onDone: () => void;
}) {
  const t = useT();
  const lang = useLang();
  const save = useSaveChannel(org);
  const del = useDeleteChannel(org);
  const [kind, setKind] = useState<NotificationKind>(channel?.kind ?? 'slack');
  const [name, setName] = useState(channel?.name ?? '');
  const [active, setActive] = useState((channel?.status ?? 'active') === 'active');
  const [language, setLanguage] = useState<'en' | 'fr'>(channel?.language ?? (lang === 'fr' ? 'fr' : 'en'));
  const [events, setEvents] = useState<NotificationEvent[]>(channel?.events ?? [...DEFAULT_EVENTS]);
  const [only, setOnly] = useState<string[]>(channel?.workflows ?? []);
  const [reason, setReason] = useState(channel?.include_reason ?? true);
  const [secret, setSecret] = useState('');
  const [clearSecret, setClearSecret] = useState(false);
  const cfg = channel?.config ?? {};
  const [url, setUrl] = useState(cfg.url ?? '');
  const [smtpHost, setSmtpHost] = useState(cfg.smtp_host ?? '');
  const [smtpPort, setSmtpPort] = useState(String(cfg.smtp_port ?? 587));
  const [security, setSecurity] = useState<'starttls' | 'tls'>(cfg.smtp_security ?? 'starttls');
  const [username, setUsername] = useState(cfg.smtp_username ?? '');
  const [from, setFrom] = useState(cfg.from ?? '');
  const [recipients, setRecipients] = useState((cfg.recipients ?? []).join('\n'));
  const [toApprovers, setToApprovers] = useState(cfg.to_approvers ?? true);
  const [toRequester, setToRequester] = useState(cfg.to_requester ?? true);
  const [confirm, setConfirm] = useState(false);

  const isHook = kind === 'slack' || kind === 'teams';
  const list = parseRecipients(recipients);
  const port = Number(smtpPort);
  const hasSecret = channel?.has_secret ?? false;
  // The stored secret serves only the destination and the user it was typed for.
  const moved =
    kind === 'webhook'
      ? url !== (cfg.url ?? '')
      : kind === 'email' &&
        username !== '' &&
        (smtpHost.trim() !== (cfg.smtp_host ?? '') || port !== (cfg.smtp_port ?? 587) || security !== (cfg.smtp_security ?? 'starttls') || username !== (cfg.smtp_username ?? ''));
  const again = hasSecret && moved && secret === '' && !clearSecret;
  const secretOK = isHook ? (secret === '' ? hasSecret : validWebhook(secret)) : kind === 'webhook' ? secret === '' || secret.length >= 16 : true;
  const ready =
    name.trim() !== '' &&
    events.length > 0 &&
    secretOK &&
    !again &&
    (kind !== 'webhook' || validWebhook(url)) &&
    (kind !== 'email' ||
      (smtpHost.trim() !== '' &&
        Number.isInteger(port) &&
        port >= 1 &&
        port <= 65535 &&
        validEmail(from) &&
        list.every(validEmail) &&
        list.length <= 50 &&
        (list.length > 0 || toApprovers || toRequester) &&
        (username === '' || secret !== '' || (hasSecret && !clearSecret))));

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!ready) return;
    const body: NotificationChannelInput = {
      name: name.trim(),
      kind,
      status: active ? 'active' : 'disabled',
      language,
      events: EVENTS.filter((x) => events.includes(x)),
      workflows: only,
      include_reason: reason,
      config:
        kind === 'webhook'
          ? { url }
          : kind === 'email'
            ? { smtp_host: smtpHost.trim(), smtp_port: port, smtp_security: security, smtp_username: username, from, recipients: list, to_approvers: toApprovers, to_requester: toRequester }
            : {},
    };
    if (secret !== '') body.secret = secret;
    else if (clearSecret) body.secret = '';
    save.mutate(channel ? { id: channel.id, body } : { body }, { onSuccess: onDone });
  };
  const toggle = <T,>(xs: T[], x: T, on: boolean) => (on ? [...xs, x] : xs.filter((y) => y !== x));
  const secretLabel: Key = isHook ? 'anot.webhook' : kind === 'email' ? 'anot.smtpPassword' : 'anot.signingKey';

  return (
    <form onSubmit={submit} aria-label={channel ? t('anot.edit', { name: channel.name }) : t('anot.new')} className="form">
      <div className="full sec">
        <b>{channel ? t('anot.edit', { name: channel.name }) : t('anot.new')}</b>
      </div>
      <label htmlFor="anot-kind" className="d">{t('anot.kind')}</label>
      <select id="anot-kind" className="box" value={kind} disabled={channel !== undefined} onChange={(e) => { setKind(e.target.value as NotificationKind); setSecret(''); }}>
        {KINDS.map((k) => (
          <option key={k} value={k}>{t(`anot.kind.${k}` as Key)}</option>
        ))}
      </select>
      <label htmlFor="anot-name" className="d">{t('anot.name')}</label>
      <input id="anot-name" className="box" maxLength={128} value={name} onChange={(e) => { setName(e.target.value); }} />
      <p className="full f">{t(`anot.help.${kind}` as Key)}</p>

      {kind === 'webhook' && (
        <>
          <label htmlFor="anot-url" className="d">{t('anot.url')}</label>
          <input id="anot-url" className="box" type="url" placeholder="https://" value={url} aria-invalid={url !== '' && !validWebhook(url)} onChange={(e) => { setUrl(e.target.value.trim()); }} />
        </>
      )}
      {kind === 'email' && (
        <>
          <label htmlFor="anot-smtp" className="d">{t('anot.smtpHost')}</label>
          <span>
            <input id="anot-smtp" className="box" placeholder="smtp.example.com" value={smtpHost} onChange={(e) => { setSmtpHost(e.target.value); }} />{' '}
            <input className="box" aria-label={t('anot.smtpPort')} inputMode="numeric" size={5} value={smtpPort} onChange={(e) => { setSmtpPort(e.target.value); }} />{' '}
            <select className="box" aria-label={t('anot.smtpSecurity')} value={security} onChange={(e) => { setSecurity(e.target.value as 'starttls' | 'tls'); }}>
              <option value="starttls">STARTTLS</option>
              <option value="tls">TLS</option>
            </select>
          </span>
          <label htmlFor="anot-user" className="d">{t('anot.smtpUser')}</label>
          <input id="anot-user" className="box" autoComplete="off" maxLength={256} value={username} onChange={(e) => { setUsername(e.target.value); }} />
          <label htmlFor="anot-from" className="d">{t('anot.from')}</label>
          <input id="anot-from" className="box" placeholder="bastion@example.com" value={from} aria-invalid={from !== '' && !validEmail(from)} onChange={(e) => { setFrom(e.target.value.trim()); }} />
          <label htmlFor="anot-to" className="d">{t('anot.recipients')}</label>
          <textarea id="anot-to" className="box" rows={2} value={recipients} aria-invalid={!list.every(validEmail)} onChange={(e) => { setRecipients(e.target.value); }} />
          <span className="d">{t('anot.alsoTo')}</span>
          <span className="checks">
            <label className="check"><input type="checkbox" checked={toApprovers} onChange={(e) => { setToApprovers(e.target.checked); }} />{t('anot.toApprovers')}</label>
            <label className="check"><input type="checkbox" checked={toRequester} onChange={(e) => { setToRequester(e.target.checked); }} />{t('anot.toRequester')}</label>
          </span>
        </>
      )}

      <label htmlFor="anot-secret" className="d">{t(secretLabel)}</label>
      <span>
        <input
          id="anot-secret"
          className="box"
          type="password"
          autoComplete="new-password"
          maxLength={2048}
          placeholder={hasSecret && !again ? t('anot.secretKept') : isHook ? 'https://' : ''}
          value={secret}
          aria-invalid={secret !== '' && !secretOK}
          onChange={(e) => { setSecret(e.target.value.trim()); setClearSecret(false); }}
        />
        {again && <span className="bad"> {t('common.secretAgain')}</span>}
        {hasSecret && !isHook && (
          <label>
            {' '}
            <input type="checkbox" checked={clearSecret} onChange={(e) => { setClearSecret(e.target.checked); setSecret(''); }} /> {t('anot.clearSecret')}
          </label>
        )}
      </span>

      <span className="d">{t('anot.events')}</span>
      <span className="checks">
        {EVENTS.map((ev) => (
          <label key={ev} className="check">
            <input type="checkbox" checked={events.includes(ev)} onChange={(e) => { setEvents(toggle(events, ev, e.target.checked)); }} /> {t(`anot.event.${ev}` as Key)}
          </label>
        ))}
      </span>
      <span className="d">{t('anot.workflows')}</span>
      <span className="checks">
        {workflows.length === 0 && <span className="f">{t('anot.allWorkflows')}</span>}
        {workflows.map((w) => (
          <label key={w.id} className="check">
            <input type="checkbox" checked={only.includes(w.id)} onChange={(e) => { setOnly(toggle(only, w.id, e.target.checked)); }} /> {w.name}
          </label>
        ))}
        {workflows.length > 0 && only.length === 0 && <div className="f">{t('anot.allWorkflows')}</div>}
      </span>
      <label htmlFor="anot-lang" className="d">{t('anot.language')}</label>
      <select id="anot-lang" className="box" value={language} onChange={(e) => { setLanguage(e.target.value as 'en' | 'fr'); }}>
        <option value="fr">Français</option>
        <option value="en">English</option>
      </select>
      <span className="d">{t('anot.options')}</span>
      <span className="checks">
        <label className="check"><input type="checkbox" checked={reason} onChange={(e) => { setReason(e.target.checked); }} />{t('anot.includeReason')}</label>
        <label className="check"><input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />{t('anot.active')}</label>
      </span>

      {(save.error ?? del.error) && (
        <div className="full">
          <ErrorLine error={save.error ?? del.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={!ready || save.isPending}>{t('common.save')} ↵</button>
        {channel && (
          <button
            className="btn kill"
            type="button"
            disabled={del.isPending}
            onClick={() => {
              if (!confirm) setConfirm(true);
              else del.mutate(channel.id, { onSuccess: onDone });
            }}
          >
            {confirm ? t('anot.deleteConfirm') : t('common.delete')}
          </button>
        )}
        <button className="btn" type="button" onClick={onDone}>{t('common.cancel')}</button>
      </div>
    </form>
  );
}

/** The channels of the organization, under its approval workflows. */
export function AccessNotifications({ org, editable, workflows }: { org: string; editable: boolean; workflows: ApprovalWorkflow[] }) {
  const t = useT();
  const fmt = useDateFormat();
  const channels = useNotificationChannels(org);
  const test = useTestChannel(org);
  const [editing, setEditing] = useState<string | null>(null);
  const items = channels.data?.items ?? [];
  const current = items.find((c) => c.id === editing);
  const where = (c: NotificationChannel) =>
    c.kind === 'email' ? [c.config.smtp_host, ...(c.config.recipients ?? [])].filter(Boolean).join(' · ') : c.kind === 'webhook' ? (c.config.url ?? '') : (c.config.host ?? '');
  return (
    <section aria-label={t('anot.title')}>
      <div className="head">
        <h2>{t('anot.title')}</h2>
        <span className="d">{t('anot.subtitle')}</span>
        <Info text={t('anot.rule')} />
        {editable && editing === null && (
          <span className="r">
            <button className="btn" type="button" onClick={() => { setEditing('new'); }}>+ {t('anot.new')}</button>
          </span>
        )}
      </div>
      {editable && editing !== null && (editing === 'new' || current) && (
        <div className="pn">
          <ChannelEditor key={editing} org={org} channel={current} workflows={workflows} onDone={() => { setEditing(null); }} />
        </div>
      )}
      {channels.isError && <ErrorLine error={channels.error} />}
      {test.data && (
        <p role="status" className={`pad ${test.data.ok ? 'go' : 'bad'}`}>
          {test.data.ok ? t('anot.testOk') : t('anot.testFailed', { error: test.data.error ?? '' })}
        </p>
      )}
      {test.error && <ErrorLine error={test.error} />}
      {channels.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('anot.name')}</th>
                <th>{t('anot.kind')}</th>
                <th>{t('anot.events')}</th>
                <th>{t('anot.lastResult')}</th>
                {editable && <th />}
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={editable ? 6 : 5} className="empty">{t('anot.none')}</td>
                </tr>
              )}
              {items.map((c) => {
                const failed = c.last_error_at && (!c.last_sent_at || c.last_error_at > c.last_sent_at);
                return (
                  <tr key={c.id} className={`row${editing === c.id ? ' sel' : ''}`} onClick={editable ? () => { setEditing(c.id); } : undefined}>
                    <td><StatusLabel status={c.status} /></td>
                    <td>
                      <b>{c.name}</b>
                      <div className="f">{where(c)}</div>
                    </td>
                    <td>{t(`anot.kind.${c.kind}` as Key)}</td>
                    <td className="d">{c.events.map((ev) => t(`anot.event.${ev}` as Key)).join(', ')}</td>
                    <td className="d">
                      {failed ? (
                        <span className="bad" title={c.last_error}>{t('anot.failedAt', { at: fmt.dateTime(c.last_error_at ?? '') })}</span>
                      ) : c.last_sent_at ? (
                        t('anot.sentAt', { at: fmt.dateTime(c.last_sent_at) })
                      ) : (
                        '—'
                      )}
                    </td>
                    {editable && (
                      <td>
                        <button type="button" className="btn" disabled={test.isPending} onClick={(e) => { e.stopPropagation(); test.mutate(c.id); }}>
                          {t('anot.test')}
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
