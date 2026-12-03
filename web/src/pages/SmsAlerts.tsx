// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import {
  AUTHS,
  FORM_TEMPLATE,
  JSON_TEMPLATE,
  KINDS,
  LANGUAGES,
  MAX_RECIPIENTS,
  needsSecret,
  normalizePhone,
  providerComplete,
  TRIGGERS,
  useSetSmsSecret,
  useSmsAlerts,
  useSmsDeliveries,
  useTestSms,
  useUpdateSmsAlerts,
  validGatewayURL,
  validPhone,
  type SmsAlerts,
  type SmsAuth,
  type SmsProvider,
  type SmsProviderKind,
  type SmsTrigger,
} from '../lib/smsalerts';

/*
 * Security alerts by SMS (ADR-0101), Enterprise Standard. The installation's
 * administrators choose the provider, the recipients and their triggers;
 * its auditors read the settings and the delivery log.
 */

interface Row {
  key: string;
  id?: string;
  name: string;
  phone: string;
  triggers: SmsTrigger[];
  enabled: boolean;
}

let rowSeq = 0;
const newKey = () => `r${String(++rowSeq)}`;

function rowsOf(st: SmsAlerts): Row[] {
  return st.recipients.map((r) => ({ key: r.id, id: r.id, name: r.name, phone: r.phone, triggers: r.triggers, enabled: r.enabled }));
}

function Health({ st }: { st: SmsAlerts }) {
  const t = useT();
  if (st.status !== 'active') return <span className="f">{t('sms.disabled')}</span>;
  if (st.failing_since) return <span className="bad">✕ {t('sms.failing')}</span>;
  if (!st.provider || (needsSecret(st.provider) && !st.provider.has_secret)) return <span className="bad">○ {t('sms.incomplete')}</span>;
  return <span className="go">● {t('sms.ok')}</span>;
}

function Settings({ st, write }: { st: SmsAlerts; write: boolean }) {
  const t = useT();
  const update = useUpdateSmsAlerts();
  const [provider, setProvider] = useState<SmsProvider>(st.provider ?? { kind: 'twilio' });
  const [rows, setRows] = useState<Row[]>(() => rowsOf(st));
  const [label, setLabel] = useState(st.label);
  const [language, setLanguage] = useState(st.language);
  const [cooldown, setCooldown] = useState(String(Math.round(st.cooldown_seconds / 60)));
  const [daily, setDaily] = useState(String(st.daily_limit));
  const [threshold, setThreshold] = useState(String(st.login_failure_threshold));
  const kind = provider.kind;
  const http = kind === 'http';
  const auth: SmsAuth = provider.auth ?? 'bearer';
  const set = (p: Partial<SmsProvider>) => { setProvider((v) => ({ ...v, ...p })); };
  const setRow = (k: string, p: Partial<Row>) => { setRows((rs) => rs.map((r) => (r.key === k ? { ...r, ...p } : r))); };
  const phones = rows.map((r) => normalizePhone(r.phone));
  const rowsOK = rows.every((r, i) => r.name.trim() !== '' && validPhone(phones[i] ?? '') && phones.indexOf(phones[i] ?? '') === i);
  const cooldownN = Number(cooldown);
  const dailyN = Number(daily);
  const thresholdN = Number(threshold);
  const limitsOK =
    Number.isInteger(cooldownN) && cooldownN >= 0 && cooldownN <= 1440 &&
    Number.isInteger(dailyN) && dailyN >= 1 && dailyN <= 10000 &&
    Number.isInteger(thresholdN) && thresholdN >= 3 && thresholdN <= 1000 &&
    label.trim() !== '';
  const full: SmsProvider = http
    ? { kind, url: (provider.url ?? '').trim(), body: provider.body ?? 'json', template: provider.template ?? JSON_TEMPLATE, auth,
        sender: (provider.sender ?? '').trim(), header: auth === 'header' ? (provider.header ?? '').trim() : '',
        username: auth === 'basic' ? (provider.username ?? '').trim() : '' }
    : { kind, account: (provider.account ?? '').trim(), sender: (provider.sender ?? '').trim() };
  const ok = providerComplete(full) && rowsOK && limitsOK;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!ok) return;
    update.mutate(
      {
        provider: full,
        label: label.trim(),
        language,
        cooldown_seconds: cooldownN * 60,
        daily_limit: dailyN,
        login_failure_threshold: thresholdN,
        recipients: rows.map((r, i) => ({
          ...(r.id ? { id: r.id } : {}),
          name: r.name.trim(),
          phone: phones[i] ?? r.phone,
          triggers: r.triggers,
          enabled: r.enabled,
        })),
      },
      { onSuccess: (s) => { setRows(rowsOf(s)); } },
    );
  };
  const toggle = (k: string, trig: SmsTrigger) => {
    setRows((rs) => rs.map((r) => (r.key !== k ? r : { ...r, triggers: r.triggers.includes(trig) ? r.triggers.filter((x) => x !== trig) : [...r.triggers, trig] })));
  };
  return (
    <form className="pn" aria-label={t('sms.settings')} onSubmit={submit} autoComplete="off">
      <fieldset disabled={!write} className="bare">
        <div className="sec"><b>{t('sms.provider')}</b></div>
        <div className="form">
          <label htmlFor="sms-kind" className="d">{t('sms.kind')}</label>
          <select id="sms-kind" className="box" value={kind} onChange={(e) => { setProvider({ kind: e.target.value as SmsProviderKind }); }}>
            {KINDS.map((k) => <option key={k} value={k}>{t(`sms.kind.${k}`)}</option>)}
          </select>
          {!http && (
            <>
              <label htmlFor="sms-account" className="d">{t('sms.account')}</label>
              <input id="sms-account" className="box" required spellCheck={false} maxLength={64} placeholder="AC…" value={provider.account ?? ''}
                aria-invalid={(provider.account ?? '') !== '' && !/^AC[0-9a-fA-F]{32}$/.test(provider.account ?? '')}
                onChange={(e) => { set({ account: e.target.value }); }} />
            </>
          )}
          {http && (
            <>
              <label htmlFor="sms-url" className="d">{t('sms.url')}</label>
              <input id="sms-url" className="box" required spellCheck={false} maxLength={2048} placeholder="https://sms.example.ch/api/send" value={provider.url ?? ''}
                aria-invalid={(provider.url ?? '') !== '' && !validGatewayURL((provider.url ?? '').trim())}
                onChange={(e) => { set({ url: e.target.value }); }} />
              <label htmlFor="sms-body" className="d">{t('sms.body')}</label>
              <select id="sms-body" className="box" value={provider.body ?? 'json'}
                onChange={(e) => {
                  const body = e.target.value as 'json' | 'form';
                  const tpl = provider.template;
                  set({ body, template: !tpl || tpl === JSON_TEMPLATE || tpl === FORM_TEMPLATE ? (body === 'json' ? JSON_TEMPLATE : FORM_TEMPLATE) : tpl });
                }}>
                <option value="json">JSON</option>
                <option value="form">application/x-www-form-urlencoded</option>
              </select>
              <label htmlFor="sms-tpl" className="d">{t('sms.template')}</label>
              <div>
                <textarea id="sms-tpl" className="box" rows={3} spellCheck={false} maxLength={4096} value={provider.template ?? JSON_TEMPLATE}
                  onChange={(e) => { set({ template: e.target.value }); }} />
                <p className="f">{t('sms.templateHint')}</p>
              </div>
              <label htmlFor="sms-auth" className="d">{t('sms.auth')}</label>
              <select id="sms-auth" className="box" value={auth} onChange={(e) => { set({ auth: e.target.value as SmsAuth }); }}>
                {AUTHS.map((a) => <option key={a} value={a}>{t(`sms.auth.${a}`)}</option>)}
              </select>
              {auth === 'header' && (
                <>
                  <label htmlFor="sms-header" className="d">{t('sms.header')}</label>
                  <input id="sms-header" className="box" required spellCheck={false} maxLength={128} placeholder="X-API-Key" value={provider.header ?? ''}
                    onChange={(e) => { set({ header: e.target.value }); }} />
                </>
              )}
              {auth === 'basic' && (
                <>
                  <label htmlFor="sms-user" className="d">{t('sms.username')}</label>
                  <input id="sms-user" className="box" required maxLength={256} value={provider.username ?? ''}
                    onChange={(e) => { set({ username: e.target.value }); }} />
                </>
              )}
            </>
          )}
          <label htmlFor="sms-sender" className="d">{t('sms.sender')}</label>
          <div>
            <input id="sms-sender" className="box" required={!http} spellCheck={false} maxLength={64} placeholder="+41791234567 · BastionOS" value={provider.sender ?? ''}
              onChange={(e) => { set({ sender: e.target.value }); }} />
            <p className="f">{t(http ? 'sms.senderHintHttp' : 'sms.senderHint')}</p>
          </div>
        </div>

        <div className="sec"><b>{t('sms.recipients')}</b><span className="r f">{rows.length} / {MAX_RECIPIENTS}</span></div>
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('sms.recipient.name')}</th>
                <th>{t('sms.recipient.phone')}</th>
                {TRIGGERS.map((tr) => <th key={tr} className="num" title={t(`sms.trigger.${tr}.hint`)}>{t(`sms.trigger.${tr}`)}</th>)}
                <th>{t('sms.recipient.enabled')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && (
                <tr><td colSpan={TRIGGERS.length + 4} className="empty">{t('sms.recipient.none')}</td></tr>
              )}
              {rows.map((r, i) => {
                const phone = phones[i] ?? '';
                const dup = phone !== '' && phones.indexOf(phone) !== i;
                return (
                  <tr key={r.key}>
                    <td><input className="box" aria-label={t('sms.recipient.name')} required maxLength={100} value={r.name} onChange={(e) => { setRow(r.key, { name: e.target.value }); }} /></td>
                    <td>
                      <input className="box" aria-label={t('sms.recipient.phone')} required inputMode="tel" spellCheck={false} maxLength={24} placeholder="+41791234567"
                        aria-invalid={r.phone !== '' && (!validPhone(phone) || dup)} value={r.phone} onChange={(e) => { setRow(r.key, { phone: e.target.value }); }} />
                    </td>
                    {TRIGGERS.map((tr) => (
                      <td key={tr} className="num">
                        <input type="checkbox" aria-label={`${r.name || t('sms.recipient.name')} · ${t(`sms.trigger.${tr}`)}`} checked={r.triggers.includes(tr)} onChange={() => { toggle(r.key, tr); }} />
                      </td>
                    ))}
                    <td><input type="checkbox" aria-label={t('sms.recipient.enabled')} checked={r.enabled} onChange={(e) => { setRow(r.key, { enabled: e.target.checked }); }} /></td>
                    <td><button type="button" className="btn" onClick={() => { setRows((rs) => rs.filter((x) => x.key !== r.key)); }}>{t('common.delete')}</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {write && (
          <p className="pad actions">
            <button type="button" className="btn" disabled={rows.length >= MAX_RECIPIENTS}
              onClick={() => { setRows((rs) => [...rs, { key: newKey(), name: '', phone: '', triggers: [...TRIGGERS], enabled: true }]); }}>
              + {t('sms.recipient.add')}
            </button>
          </p>
        )}

        <div className="sec"><b>{t('sms.limits')}</b></div>
        <div className="form">
          <label htmlFor="sms-label" className="d">{t('sms.label')}</label>
          <input id="sms-label" className="box" required maxLength={40} value={label} onChange={(e) => { setLabel(e.target.value); }} />
          <label htmlFor="sms-lang" className="d">{t('sms.language')}</label>
          <select id="sms-lang" className="box" value={language} onChange={(e) => { setLanguage(e.target.value as SmsAlerts['language']); }}>
            {LANGUAGES.map((l) => <option key={l} value={l}>{t(`sms.lang.${l}`)}</option>)}
          </select>
          <label htmlFor="sms-cool" className="d">{t('sms.cooldown')}</label>
          <input id="sms-cool" className="box" type="number" min={0} max={1440} value={cooldown} onChange={(e) => { setCooldown(e.target.value); }} />
          <label htmlFor="sms-daily" className="d">{t('sms.daily')}</label>
          <input id="sms-daily" className="box" type="number" min={1} max={10000} value={daily} onChange={(e) => { setDaily(e.target.value); }} />
          <label htmlFor="sms-thr" className="d">{t('sms.threshold')}</label>
          <input id="sms-thr" className="box" type="number" min={3} max={1000} value={threshold} onChange={(e) => { setThreshold(e.target.value); }} />
          <p className="full f">{t('sms.limitsHint')}</p>
          {update.error && (
            <div className="full">
              <ErrorLine error={update.error} />
            </div>
          )}
          {update.isSuccess && <p className="full go" role="status">{t('sms.saved')}</p>}
          {write && (
            <div className="full actions">
              <button className="btn pri" type="submit" disabled={!ok || update.isPending}>{t('common.save')} ↵</button>
            </div>
          )}
        </div>
      </fieldset>
    </form>
  );
}

function Secret({ st }: { st: SmsAlerts }) {
  const t = useT();
  const [secret, setSecret] = useState('');
  const save = useSetSmsSecret();
  const p = st.provider;
  if (!needsSecret(p)) return null;
  const what = p?.kind === 'twilio' ? 'sms.secret.twilio' : 'sms.secret.http';
  return (
    <form
      className="pad actions"
      onSubmit={(e) => {
        e.preventDefault();
        if (secret) save.mutate(secret, { onSuccess: () => { setSecret(''); } });
      }}
    >
      <input type="password" className="box" aria-label={t(what)} placeholder={t(what)} autoComplete="new-password" maxLength={4096}
        value={secret} onChange={(e) => { setSecret(e.target.value); }} />
      <button type="submit" className="btn" disabled={!secret || save.isPending}>{t('sms.setSecret')}</button>
      <span className={p?.has_secret ? 'f' : 'bad'}>{p?.has_secret ? t('sms.secretSet') : t('sms.secretMissing')}</span>
      {save.error && <ErrorLine error={save.error} />}
    </form>
  );
}

function Status({ st, write }: { st: SmsAlerts; write: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const update = useUpdateSmsAlerts();
  const test = useTestSms();
  const [to, setTo] = useState('');
  const active = st.status === 'active';
  const saved = st.recipients;
  const target = to || saved[0]?.id || '';
  return (
    <section className="pn" aria-label={t('sms.state')}>
      <div className="sec">
        <b>{t('sms.state')}</b>
        <span className="r"><Health st={st} /></span>
      </div>
      {st.failing_since && (
        <p className="pad bad" role="alert">{t('sms.failingSince', { at: fmt.dateTime(st.failing_since) })} {st.last_error}</p>
      )}
      <div className="kv">
        <span>{t('sms.sentToday')}</span>
        <span>{fmt.number(st.sent_today)} / {fmt.number(st.daily_limit)}</span>
        <span>{t('sms.lastSent')}</span>
        <span>{st.last_sent_at ? fmt.dateTime(st.last_sent_at) : '—'}</span>
        <span>{t('sms.lastError')}</span>
        <span>{st.last_error ? `${st.last_error_at ? fmt.dateTime(st.last_error_at) : ''} ${st.last_error}` : '—'}</span>
      </div>
      {write && <Secret st={st} />}
      {write && (
        <div className="pad">
          <p className="actions">
            <button type="button" className={active ? 'btn' : 'btn pri'} disabled={update.isPending || (!active && !st.provider)}
              onClick={() => { update.mutate({ status: active ? 'disabled' : 'active' }); }}>
              {active ? t('sms.disable') : t('sms.enable')}
            </button>
            {saved.length > 0 && (
              <>
                <select className="box" aria-label={t('sms.testTo')} value={target} onChange={(e) => { setTo(e.target.value); }}>
                  {saved.map((r) => <option key={r.id} value={r.id}>{r.name} · {r.phone}</option>)}
                </select>
                <button type="button" className="btn" disabled={test.isPending || !st.provider || !target} onClick={() => { test.mutate(target); }}>{t('sms.test')}</button>
              </>
            )}
          </p>
          {(update.error ?? test.error) && <ErrorLine error={update.error ?? test.error} />}
          {test.data && (
            <p role="status" className={test.data.delivered ? 'go' : 'bad'}>
              {test.data.delivered ? t('sms.testOk') : t('sms.testFailed', { error: test.data.error ?? '' })}
            </p>
          )}
        </div>
      )}
    </section>
  );
}

function Deliveries() {
  const t = useT();
  const fmt = useDateFormat();
  const list = useSmsDeliveries();
  const items = list.data?.items ?? [];
  return (
    <section className="pn" aria-label={t('sms.deliveries')}>
      <div className="sec"><b>{t('sms.deliveries')}</b></div>
      {list.isError && <ErrorLine error={list.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('sms.delivery.at')}</th>
              <th>{t('sms.delivery.trigger')}</th>
              <th>{t('sms.recipient.name')}</th>
              <th>{t('sms.recipient.phone')}</th>
              <th>{t('sms.delivery.status')}</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && (
              <tr><td colSpan={5} className="empty">{t('sms.delivery.none')}</td></tr>
            )}
            {items.map((d) => (
              <tr key={d.id}>
                <td>{fmt.dateTime(d.at)}</td>
                <td>{d.trigger === 'test' ? t('sms.trigger.test') : TRIGGERS.includes(d.trigger as SmsTrigger) ? t(`sms.trigger.${d.trigger as SmsTrigger}`) : d.trigger}</td>
                <td>{d.recipient}</td>
                <td><code>{d.phone}</code></td>
                <td className={d.status === 'sent' ? 'go' : d.status === 'failed' ? 'bad' : 'f'} title={d.error ?? d.provider_id}>
                  {t(`sms.status.${d.status}`)}{d.error ? ` · ${d.error}` : ''}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function SmsAlertsPage() {
  const t = useT();
  const { permissions } = useSession();
  const write = permissions.has('installation:alerts:write');
  const st = useSmsAlerts();
  return (
    <>
      <div className="head">
        <h1>{t('sms.title')}</h1>
        <span className="d">{t('sms.subtitle')}</span>
      </div>
      <p className="pad f">{t('sms.intro')}</p>
      {st.isError && <ErrorLine error={st.error} />}
      {st.isPending ? (
        <Loading />
      ) : st.data ? (
        <>
          <Status st={st.data} write={write} />
          <Settings key={st.data.updated_at ?? 'new'} st={st.data} write={write} />
          <Deliveries />
        </>
      ) : null}
    </>
  );
}
