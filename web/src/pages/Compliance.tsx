// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { GroupCombo } from '../components/GroupCombo';
import { MemberCombo } from '../components/MemberCombo';
import { CopyButton, DeleteButton, ErrorLine, Gauge, Loading } from '../components/ui';
import {
  CAMPAIGN_STATUSES,
  exportContentURL,
  ITEM_FILTERS,
  KINDS,
  lastMonth,
  packContentURL,
  parseRecipients,
  REPORT_DEFAULTS,
  REPORT_LANGUAGES,
  reportContentURL,
  useCampaign,
  useCampaignItems,
  useCampaigns,
  useCompliance,
  useComplianceActions,
  useExportActions,
  useMyReviews,
  usePacks,
  useRecordingExports,
  useReports,
  useReportSettings,
  useSchedule,
  type Campaign,
  type CampaignInput,
  type CampaignStatus,
  type ComplianceReport,
  type DecideTotal,
  type EvidencePack,
  type ItemFilter,
  type RecertificationItem,
  type RecertificationKind,
  type RecordingExport,
  type ReportSettingsInput,
} from '../lib/compliance';
import { duration, size } from '../lib/connections';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { fromLocalInput, toLocalInput } from '../lib/policies';
import { useSession } from '../lib/session';

/*
 * Compliance Center (premium ADR-0005): the administration of access
 * recertification campaigns and evidence packs under Console, and the
 * reviews a member is asked for under the workspace. Reviewers are named
 * per campaign and hold no permission of their own: the module decides
 * what they see, never their own access.
 */

const DAY = 24 * 60 * 60 * 1000;

/** Codes a page may show in words; any other shows as it is. */
const CODES = new Set([
  'SEND_FAILED',
  'MAIL_NOT_CONFIGURED',
  'RECIPIENT_NOT_ALLOWED',
  'NOT_MADE',
  'TOO_MANY',
  'TOO_LARGE',
  'MODULE_NOT_ENTITLED',
  'CORE_UNREACHABLE',
  'INTERRUPTED',
  'SELF_REVIEW',
  'ALREADY_DECIDED',
  'NOT_FOUND',
  'LAST_ADMIN',
  'MANAGED',
  'OWNER_NOT_ALLOWED',
  'REVIEWER_NOT_ALLOWED',
]);

function useCodeText() {
  const t = useT();
  return (code: string | undefined) => {
    if (!code) return '';
    return CODES.has(code) ? `${t(`cc.err.${code}` as Key)} (${code})` : code;
  };
}

function Unavailable({ title }: { title: Key }) {
  const t = useT();
  return (
    <>
      <div className="head">
        <h1>{t(title)}</h1>
      </div>
      <div className="pad">
        <p className="callout">{t('cc.notAvailable')}</p>
      </div>
    </>
  );
}

function CampaignState({ status }: { status: CampaignStatus }) {
  const t = useT();
  const tone = status === 'open' ? 'go' : status === 'failed' ? 'bad' : status === 'collecting' ? 'hi' : '';
  return <span className={`st ${tone}`}>{t(`cc.status.${status}` as Key)}</span>;
}

/** How far a campaign has gone: decided out of total. */
function Progress({ c }: { c: Campaign }) {
  const t = useT();
  const done = c.counts.total - c.counts.pending;
  return <span className="d">{t('cc.progress', { done, total: c.counts.total })}</span>;
}

/** A chosen member or group, with a button that takes it back. */
function Chips({ items, onRemove }: { items: readonly { id: string; label: string }[]; onRemove: (id: string) => void }) {
  const t = useT();
  if (items.length === 0) return null;
  return (
    <span className="chips full">
      {items.map((x) => (
        <button key={x.id} type="button" className="chip" title={t('cc.remove', { name: x.label })} aria-label={t('cc.remove', { name: x.label })} onClick={() => { onRemove(x.id); }}>
          {x.label} ×
        </button>
      ))}
    </span>
  );
}

function CampaignEditor({ org, onDone }: { org: string; onDone: (c: Campaign) => void }) {
  const t = useT();
  const { launch } = useComplianceActions(org);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [kinds, setKinds] = useState<ReadonlySet<RecertificationKind>>(new Set(KINDS));
  const [groups, setGroups] = useState<{ id: string; label: string }[]>([]);
  const [reviewers, setReviewers] = useState<{ id: string; label: string }[]>([]);
  // When the form opened: the module checks the due date again on launch.
  const [opened] = useState(() => Date.now());
  const [due, setDue] = useState(() => toLocalInput(new Date(opened + 14 * DAY).toISOString()));
  const [onExpiry, setOnExpiry] = useState<'keep' | 'revoke'>('keep');
  const [repeat, setRepeat] = useState('0');
  const repeatDays = Math.round(Number(repeat));
  const dueAt = fromLocalInput(due);
  const span = dueAt ? new Date(dueAt).getTime() - opened : 0;
  const problem: Key | undefined =
    kinds.size === 0
      ? 'cc.needKind'
      : reviewers.length === 0
        ? 'cc.needReviewer'
        : !dueAt || span < 60 * 60 * 1000 || span > 366 * DAY
          ? 'cc.dueRange'
          : repeatDays !== 0 && (!Number.isFinite(repeatDays) || repeatDays < 7 || repeatDays > 366)
            ? 'cc.repeatRange'
            : repeatDays !== 0 && span > repeatDays * DAY
              ? 'cc.repeatBeforeDue'
              : undefined;
  const toggleKind = (k: RecertificationKind) => {
    setKinds((s) => {
      const n = new Set(s);
      if (n.has(k)) n.delete(k);
      else n.add(k);
      return n;
    });
  };
  const add = (list: { id: string; label: string }[], set: (v: { id: string; label: string }[]) => void, max: number) => (id: string, label: string) => {
    if (id && !list.some((x) => x.id === id) && list.length < max) set([...list, { id, label: label || id }]);
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (problem || !dueAt) return;
    const body: CampaignInput = {
      name: name.trim(),
      description: description.trim(),
      kinds: KINDS.filter((k) => kinds.has(k)),
      group_ids: kinds.has('group') ? groups.map((g) => g.id) : [],
      policy_ids: [],
      reviewer_ids: reviewers.map((r) => r.id),
      due_at: dueAt,
      on_expiry: onExpiry,
      repeat_days: repeatDays,
    };
    launch.mutate(body, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} aria-label={t('cc.new')} className="form">
      <div className="full sec">
        <b>{t('cc.new')}</b>
      </div>
      <label htmlFor="cc-name" className="d">
        {t('cc.name')}
      </label>
      <input id="cc-name" className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="cc-desc" className="d">
        {t('cc.description')}
      </label>
      <textarea id="cc-desc" className="box" rows={2} maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <span className="d">{t('cc.kinds')}</span>
      <span className="actions">
        {KINDS.map((k) => (
          <label key={k} className="check">
            <input type="checkbox" checked={kinds.has(k)} onChange={() => { toggleKind(k); }} />
            {t(`cc.kind.${k}` as Key)}
          </label>
        ))}
      </span>
      {kinds.has('group') && (
        <>
          <GroupCombo
            key={`g${String(groups.length)}`}
            org={org}
            id="cc-groups"
            label={t('cc.groups')}
            placeholder={groups.length === 0 ? t('cc.allGroups') : t('cc.addGroup')}
            onPick={add(groups, setGroups, 100)}
          />
          <Chips items={groups} onRemove={(id) => { setGroups(groups.filter((g) => g.id !== id)); }} />
        </>
      )}
      <p className="full f">{t('cc.scopeHint')}</p>
      <MemberCombo
        key={`r${String(reviewers.length)}`}
        org={org}
        id="cc-reviewers"
        label={t('cc.reviewers')}
        placeholder={t('cc.findReviewer')}
        onPick={add(reviewers, setReviewers, 20)}
      />
      <Chips items={reviewers} onRemove={(id) => { setReviewers(reviewers.filter((r) => r.id !== id)); }} />
      <p className="full f">{t('cc.reviewersHint')}</p>
      <label htmlFor="cc-due" className="d">
        {t('cc.due')}
      </label>
      <input id="cc-due" className="box" type="datetime-local" required value={due} onChange={(e) => { setDue(e.target.value); }} />
      <label htmlFor="cc-expiry" className="d">
        {t('cc.onExpiry')}
      </label>
      <select id="cc-expiry" className="box" value={onExpiry} onChange={(e) => { setOnExpiry(e.target.value === 'revoke' ? 'revoke' : 'keep'); }}>
        <option value="keep">{t('cc.expiry.keep')}</option>
        <option value="revoke">{t('cc.expiry.revoke')}</option>
      </select>
      <label htmlFor="cc-repeat" className="d">
        {t('cc.repeat')}
      </label>
      <input id="cc-repeat" className="box" type="number" min={0} max={366} value={repeat} onChange={(e) => { setRepeat(e.target.value); }} />
      <p className="full f">{t('cc.repeatHint')}</p>
      {problem && name.trim() !== '' && (
        <p className="full callout bad" role="alert">
          {t(problem)}
        </p>
      )}
      {launch.isError && (
        <div className="full">
          <ErrorLine error={launch.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={launch.isPending || problem !== undefined}>
          {launch.isPending ? t('cc.launching') : t('cc.launch')}
        </button>
      </div>
    </form>
  );
}

function CampaignsTable({ org, onOpen }: { org: string; onOpen: (c: Campaign) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  const [status, setStatus] = useState<CampaignStatus | ''>('');
  const campaigns = useCampaigns(org, status);
  const list = campaigns.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <div className="head">
        <h2>{t('cc.campaigns')}</h2>
        <span className="r actions">
          <label htmlFor="cc-status" className="d">
            {t('cc.statusLabel')}
          </label>
          <select id="cc-status" className="box" value={status} onChange={(e) => { setStatus(e.target.value as CampaignStatus | ''); }}>
            <option value="">{t('cc.allStatuses')}</option>
            {CAMPAIGN_STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(`cc.status.${s}` as Key)}
              </option>
            ))}
          </select>
        </span>
      </div>
      {campaigns.isError && <ErrorLine error={campaigns.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('cc.statusLabel')}</th>
              <th>{t('cc.name')}</th>
              <th>{t('cc.kinds')}</th>
              <th>{t('cc.decided')}</th>
              <th>{t('cc.due')}</th>
              <th>{t('cc.owner')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {campaigns.isPending ? t('common.loading') : t('cc.noCampaigns')}
                </td>
              </tr>
            )}
            {list.map((c) => (
              <tr key={c.id} className="row" onClick={() => { onOpen(c); }}>
                <td>
                  <CampaignState status={c.status} />
                  {c.error && <div className="f bad">{code(c.error)}</div>}
                </td>
                <td>
                  <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); onOpen(c); }}>
                    {c.name}
                  </button>
                  {c.repeat_days > 0 && <div className="f">{t('cc.repeats', { n: c.repeat_days })}</div>}
                </td>
                <td className="d">{c.kinds.map((k) => t(`cc.kind.${k}` as Key)).join(', ')}</td>
                <td>
                  <Progress c={c} />
                </td>
                <td className="d">{c.closed_at ? t('cc.closedOn', { at: fmt.date(c.closed_at) }) : fmt.dateTime(c.due_at)}</td>
                <td className="d">{c.owner.name}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {campaigns.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={campaigns.isFetchingNextPage} onClick={() => void campaigns.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

function PackState({ pack }: { pack: EvidencePack }) {
  const t = useT();
  const tone = pack.status === 'ready' ? 'go' : pack.status === 'failed' ? 'bad' : 'hi';
  return <span className={`st ${tone}`}>{t(`cc.pack.${pack.status}` as Key)}</span>;
}

function sizeText(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MiB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(0)} KiB`;
  return `${String(n)} B`;
}

function Evidence({ org, manages, stops }: { org: string; manages: boolean; stops: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  const packs = usePacks(org);
  const schedule = useSchedule(org);
  const { makePack, setSchedule, stopSchedule } = useComplianceActions(org);
  const [days, setDays] = useState('');
  const list = packs.data?.pages.flatMap((p) => p.items) ?? [];
  const running = list.some((p) => p.status === 'running');
  const n = Math.round(Number(days || schedule.data?.interval_days || 30));
  const validDays = Number.isFinite(n) && n >= 1 && n <= 366;
  return (
    <>
      <div className="head">
        <h2>{t('cc.packs')}</h2>
        {manages && (
          <span className="r">
            <button className="btn pri" type="button" disabled={makePack.isPending || running} onClick={() => { makePack.mutate(); }}>
              {running ? t('cc.packRunning') : t('cc.makePack')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="f">{t('cc.packHint')}</p>
        {makePack.isError && <ErrorLine error={makePack.error} />}
        {schedule.isError && <ErrorLine error={schedule.error} />}
        <p>
          {schedule.data
            ? t('cc.scheduleOn', { n: schedule.data.interval_days, owner: schedule.data.owner.name, next: fmt.dateTime(schedule.data.next_at) })
            : schedule.isPending
              ? t('common.loading')
              : t('cc.scheduleOff')}
        </p>
        {manages && (
          <div className="actions">
            <label htmlFor="cc-every" className="d">
              {t('cc.every')}
            </label>
            <input
              id="cc-every"
              className="box"
              type="number"
              min={1}
              max={366}
              value={days || String(schedule.data?.interval_days ?? 30)}
              onChange={(e) => { setDays(e.target.value); }}
            />
            <span className="d">{t('cc.days')}</span>
            <button
              type="button"
              className="btn"
              disabled={setSchedule.isPending || !validDays}
              onClick={() => { setSchedule.mutate(n, { onSuccess: () => { setDays(''); } }); }}
            >
              {schedule.data ? t('cc.scheduleChange') : t('cc.scheduleSet')}
            </button>
          </div>
        )}
        {/* Stopping stays open once the license has ended. */}
        {stops && schedule.data && (
          <div className="actions">
            <DeleteButton label={t('cc.scheduleStop')} confirm={t('cc.scheduleStopConfirm')} busy={stopSchedule.isPending} onDelete={() => { stopSchedule.mutate(); }} />
          </div>
        )}
        {setSchedule.isError && <ErrorLine error={setSchedule.error} />}
        {stopSchedule.isError && <ErrorLine error={stopSchedule.error} />}
        {manages && <p className="f">{t('cc.scheduleHint')}</p>}
      </div>
      {packs.isError && <ErrorLine error={packs.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('cc.statusLabel')}</th>
              <th>{t('cc.packMade')}</th>
              <th>{t('cc.packBy')}</th>
              <th>{t('cc.packSize')}</th>
              <th>SHA-256</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {packs.isPending ? t('common.loading') : t('cc.noPacks')}
                </td>
              </tr>
            )}
            {list.map((p) => (
              <tr key={p.id}>
                <td>
                  <PackState pack={p} />
                  {p.error && <div className="f bad">{code(p.error)}</div>}
                </td>
                <td className="d">{fmt.stamp(p.ready_at ?? p.created_at)}</td>
                <td className="d">
                  {p.requested_by.name}
                  {p.trigger === 'schedule' ? ` · ${t('cc.scheduled')}` : ''}
                </td>
                <td className="d">{p.status === 'ready' ? sizeText(p.size_bytes) : ''}</td>
                <td className="d mono">
                  {p.sha256 && (
                    <>
                      <span title={p.sha256}>{p.sha256.slice(0, 16)}…</span> <CopyButton text={p.sha256} label={t('cc.copyDigest')} />
                    </>
                  )}
                </td>
                <td>
                  {p.status === 'ready' && (
                    <a className="btn" href={packContentURL(org, p.id)} download={`evidence-pack-${p.id}.json`}>
                      {t('cc.download')}
                    </a>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {packs.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={packs.isFetchingNextPage} onClick={() => void packs.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

const WEEK_DAYS = [1, 2, 3, 4, 5, 6, 7] as const;

function ReportState({ r }: { r: ComplianceReport }) {
  const t = useT();
  const tone = r.status === 'ready' ? 'go' : r.status === 'failed' ? 'bad' : 'hi';
  return <span className={`st ${tone}`}>{t(`cc.pack.${r.status}` as Key)}</span>;
}

function DeliveryState({ r }: { r: ComplianceReport }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  if (r.delivery === 'none') return <span className="d">-</span>;
  const tone = r.delivery === 'sent' ? 'go' : r.delivery === 'failed' ? 'bad' : 'hi';
  return (
    <>
      <span className={`st ${tone}`}>{t(`cc.rep.delivery.${r.delivery}` as Key)}</span>
      {r.sent_at && <div className="f">{fmt.stamp(r.sent_at)}</div>}
      {r.delivery_error && <div className="f bad">{code(r.delivery_error)}</div>}
    </>
  );
}

/** The report settings: read by readers, changed by managers. */
function ReportSettingsForm({ org, manages, stops }: { org: string; manages: boolean; stops: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const settings = useReportSettings(org);
  const { saveReportSettings, removeReportSettings } = useComplianceActions(org);
  const current: ReportSettingsInput = settings.data ?? REPORT_DEFAULTS;
  const [draft, setDraft] = useState<ReportSettingsInput | null>(null);
  const [recipientsText, setRecipientsText] = useState<string | null>(null);
  const v = draft ?? current;
  const text = recipientsText ?? current.recipients.join('\n');
  const recipients = parseRecipients(text);
  const edit = (patch: Partial<ReportSettingsInput>) => { setDraft({ ...v, ...patch }); };
  const valid =
    recipients.bad.length === 0 &&
    recipients.list.length <= 10 &&
    v.work_days.length > 0 &&
    v.work_end > v.work_start &&
    v.unused_days >= 30 &&
    v.unused_days <= 365 &&
    v.time_zone.trim() !== '' &&
    (!v.monthly || recipients.list.length > 0);
  const save = (e: SyntheticEvent) => {
    e.preventDefault();
    saveReportSettings.mutate(
      { ...v, time_zone: v.time_zone.trim(), recipients: recipients.list },
      { onSuccess: () => { setDraft(null); setRecipientsText(null); } },
    );
  };
  const days = t('cc.rep.days').split(',');
  if (settings.isPending) return <p className="pad">{t('common.loading')}</p>;
  return (
    <form className="pad" onSubmit={save}>
      {settings.isError && <ErrorLine error={settings.error} />}
      <p>
        {settings.data?.monthly && settings.data.next_at
          ? t('cc.rep.monthlyOn', { owner: settings.data.owner.name, next: fmt.dateTime(settings.data.next_at) })
          : t('cc.rep.monthlyOff')}
      </p>
      {settings.data && !settings.data.mail_configured && <p className="callout">{t('cc.rep.noMail')}</p>}
      <div className="form">
        <fieldset className="part" disabled={!manages}>
          <span className="d">{t('cc.rep.monthlyLabel')}</span>
          <label className="check">
            <input type="checkbox" checked={v.monthly} onChange={(e) => { edit({ monthly: e.target.checked }); }} /> {t('cc.rep.monthly')}
          </label>
          <label htmlFor="cc-rep-lang" className="d">
            {t('cc.rep.language')}
          </label>
          <select id="cc-rep-lang" className="box" value={v.language} onChange={(e) => { edit({ language: e.target.value as ReportSettingsInput['language'] }); }}>
            {REPORT_LANGUAGES.map((l) => (
              <option key={l} value={l}>
                {t(`cc.rep.lang.${l}` as Key)}
              </option>
            ))}
          </select>
          <label htmlFor="cc-rep-tz" className="d">
            {t('cc.rep.timeZone')}
          </label>
          <input id="cc-rep-tz" className="box" value={v.time_zone} maxLength={64} placeholder="Europe/Paris" onChange={(e) => { edit({ time_zone: e.target.value }); }} />
          <span className="d">{t('cc.rep.workDays')}</span>
          <span className="actions">
            {WEEK_DAYS.map((d) => (
              <label key={d} className="check">
                <input
                  type="checkbox"
                  checked={v.work_days.includes(d)}
                  onChange={(e) => {
                    edit({ work_days: e.target.checked ? [...v.work_days, d].sort() : v.work_days.filter((x) => x !== d) });
                  }}
                />
                {days[d - 1]}
              </label>
            ))}
          </span>
          <span className="d">{t('cc.rep.workHours')}</span>
          <span className="actions">
            <input className="box" type="time" aria-label={t('cc.rep.workStart')} value={v.work_start} onChange={(e) => { edit({ work_start: e.target.value }); }} />
            <span className="d">-</span>
            <input className="box" type="time" aria-label={t('cc.rep.workEnd')} value={v.work_end} onChange={(e) => { edit({ work_end: e.target.value }); }} />
          </span>
          <label htmlFor="cc-rep-unused" className="d">
            {t('cc.rep.unusedDays')}
          </label>
          <input
            id="cc-rep-unused"
            className="box num"
            type="number"
            min={30}
            max={365}
            value={v.unused_days}
            onChange={(e) => { edit({ unused_days: Math.round(Number(e.target.value)) }); }}
          />
          <label htmlFor="cc-rep-to" className="d">
            {t('cc.rep.recipients')}
          </label>
          <textarea id="cc-rep-to" className="box" rows={3} value={text} placeholder="rssi@example.com" onChange={(e) => { setRecipientsText(e.target.value); }} />
          {recipients.bad.length > 0 && <span className="full f bad">{t('cc.rep.badRecipients', { list: recipients.bad.join(', ') })}</span>}
          {v.monthly && recipients.list.length === 0 && <span className="full f">{t('cc.rep.needRecipients')}</span>}
          <span className="d">{t('cc.rep.mail')}</span>
          <label className="check">
            <input type="checkbox" checked={v.attach_pdf} onChange={(e) => { edit({ attach_pdf: e.target.checked }); }} /> {t('cc.rep.attach')}
          </label>
        </fieldset>
      </div>
      {manages && (
        <div className="actions">
          <button className="btn pri" type="submit" disabled={!valid || saveReportSettings.isPending || (draft === null && recipientsText === null)}>
            {t('common.save')}
          </button>
          {(draft !== null || recipientsText !== null) && (
            <button type="button" className="btn" onClick={() => { setDraft(null); setRecipientsText(null); }}>
              {t('common.cancel')}
            </button>
          )}
        </div>
      )}
      {stops && settings.data && (
        <div className="actions">
          <DeleteButton
            label={t('cc.rep.remove')}
            confirm={t('cc.rep.removeConfirm')}
            busy={removeReportSettings.isPending}
            onDelete={() => { removeReportSettings.mutate(undefined, { onSuccess: () => { setDraft(null); setRecipientsText(null); } }); }}
          />
        </div>
      )}
      {saveReportSettings.isError && <ErrorLine error={saveReportSettings.error} />}
      {removeReportSettings.isError && <ErrorLine error={removeReportSettings.error} />}
      <p className="f">{t('cc.rep.settingsHint')}</p>
    </form>
  );
}

function Reports({ org, manages, stops }: { org: string; manages: boolean; stops: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  const reports = useReports(org);
  const settings = useReportSettings(org);
  const { makeReport } = useComplianceActions(org);
  const [month, setMonth] = useState(lastMonth());
  const [send, setSend] = useState(false);
  // The latest month that can be asked: the current one, up to now.
  const [maxMonth] = useState(() => lastMonth(new Date(Date.now() + 31 * DAY)));
  const list = reports.data?.pages.flatMap((p) => p.items) ?? [];
  const running = list.some((r) => r.status === 'running');
  const canSend = (settings.data?.recipients.length ?? 0) > 0 && (settings.data?.mail_configured ?? false);
  const figure = (r: ComplianceReport, k: string) => r.highlights?.[k] ?? 0;
  return (
    <>
      <div className="head">
        <h2>{t('cc.reports')}</h2>
      </div>
      <div className="pad">
        <p className="f">{t('cc.rep.hint')}</p>
        {manages && (
          <div className="actions">
            <label htmlFor="cc-month" className="d">
              {t('cc.rep.month')}
            </label>
            <input id="cc-month" className="box" type="month" max={maxMonth} value={month} onChange={(e) => { setMonth(e.target.value); }} />
            <label>
              <input type="checkbox" checked={send && canSend} disabled={!canSend} onChange={(e) => { setSend(e.target.checked); }} /> {t('cc.rep.send')}
            </label>
            <button
              className="btn pri"
              type="button"
              disabled={makeReport.isPending || running || !/^\d{4}-\d{2}$/.test(month)}
              onClick={() => { makeReport.mutate({ month, send: send && canSend }); }}
            >
              {running ? t('cc.packRunning') : t('cc.rep.make')}
            </button>
          </div>
        )}
        {makeReport.isError && <ErrorLine error={makeReport.error} />}
      </div>
      {reports.isError && <ErrorLine error={reports.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('cc.rep.month')}</th>
              <th>{t('cc.statusLabel')}</th>
              <th>{t('cc.packMade')}</th>
              <th>{t('cc.rep.findings')}</th>
              <th>{t('cc.rep.delivery')}</th>
              <th>SHA-256</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  {reports.isPending ? t('common.loading') : t('cc.rep.none')}
                </td>
              </tr>
            )}
            {list.map((r) => (
              <tr key={r.id}>
                <td>
                  {r.month} <span className="d">· {r.language.toUpperCase()}</span>
                </td>
                <td>
                  <ReportState r={r} />
                  {r.error && <div className="f bad">{code(r.error)}</div>}
                </td>
                <td className="d">
                  {fmt.stamp(r.ready_at ?? r.created_at)}
                  <div className="f">
                    {r.requested_by.name}
                    {r.trigger === 'schedule' ? ` · ${t('cc.scheduled')}` : ''}
                  </div>
                </td>
                <td className="d">
                  {r.status === 'ready' &&
                    t('cc.rep.figures', {
                      unused: figure(r, 'unused_accesses'),
                      off: figure(r, 'off_hours_sessions'),
                      mfa: figure(r, 'members_without_mfa'),
                    })}
                </td>
                <td>
                  <DeliveryState r={r} />
                </td>
                <td className="d mono">
                  {r.sha256 && (
                    <>
                      <span title={r.sha256}>{r.sha256.slice(0, 16)}…</span> <CopyButton text={r.sha256} label={t('cc.copyDigest')} />
                    </>
                  )}
                </td>
                <td>
                  {r.status === 'ready' && (
                    <a className="btn" href={reportContentURL(org, r.id)} download={`compliance-report-${r.month}.pdf`}>
                      {t('cc.download')}
                    </a>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {reports.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={reports.isFetchingNextPage} onClick={() => void reports.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
      <div className="head">
        <h2>{t('cc.rep.settings')}</h2>
      </div>
      <ReportSettingsForm key={org} org={org} manages={manages} stops={stops} />
    </>
  );
}

function ExportState({ x }: { x: RecordingExport }) {
  const t = useT();
  const tone = x.status === 'ready' ? 'go' : x.status === 'failed' ? 'red' : x.status === 'expired' ? 'off' : 'amb';
  return <span className={`st st-${tone}`}>{t(`cc.vid.${x.status}` as Key)}</span>;
}

/** Why an export failed, in words when the page knows the code. */
const EXPORT_CODES = new Set(['TOO_LONG', 'TOO_LARGE', 'RECORDING_NOT_FOUND', 'RECORDING_FORMAT', 'RECORDING_CORRUPT', 'RENDER_FAILED', 'INTERRUPTED', 'MODULE_NOT_ENTITLED']);

/** The video exports of recorded sessions (premium ADR-0014): made from the recordings page. */
function Videos({ org, deletes }: { org: string; deletes: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = (c: string) => (EXPORT_CODES.has(c) ? `${t(`cc.vid.err.${c}` as Key)} (${c})` : c);
  const exports = useRecordingExports(org);
  const { remove } = useExportActions(org);
  const list = exports.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <div className="head">
        <h2>{t('cc.videos')}</h2>
      </div>
      {exports.isError && <ErrorLine error={exports.error} />}
      {remove.isError && <ErrorLine error={remove.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              <th>{t('cc.vid.session')}</th>
              <th>{t('cc.statusLabel')}</th>
              <th>{t('cc.packMade')}</th>
              <th className="num">{t('cc.vid.length')}</th>
              <th>SHA-256</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  {exports.isPending ? t('common.loading') : t('cc.vid.none')}
                </td>
              </tr>
            )}
            {list.map((x) => (
              <tr key={x.id}>
                <td>
                  <Link to={`/admin/sessions/${x.connection_id}/recordings`}>
                    {x.session.username ?? '?'} → {x.session.account ?? '?'}@{x.session.asset ?? '?'}
                  </Link>
                  <div className="f">
                    #{x.channel}
                    {x.session.started_at ? ` · ${fmt.dateTime(x.session.started_at)}` : ''}
                    {x.idle_limit_seconds > 0 ? ` · ${t('cc.vid.short')}` : ''}
                  </div>
                </td>
                <td>
                  <ExportState x={x} />
                  {x.error && <div className="f bad">{code(x.error)}</div>}
                </td>
                <td className="d">
                  {fmt.stamp(x.ready_at ?? x.created_at)}
                  <div className="f">
                    {x.requested_by.name}
                    {x.expires_at && x.status === 'ready' ? ` · ${t('cc.vid.until', { at: fmt.stamp(x.expires_at) })}` : ''}
                  </div>
                </td>
                <td className="d num">
                  {x.status === 'ready' && (
                    <>
                      {duration(new Date(0).toISOString(), new Date(x.duration_ms))}
                      <div className="f">{size(x.size_bytes)}</div>
                    </>
                  )}
                </td>
                <td className="d mono">
                  {x.sha256 && (
                    <>
                      <span title={x.sha256}>{x.sha256.slice(0, 16)}…</span> <CopyButton text={x.sha256} label={t('cc.copyDigest')} />
                    </>
                  )}
                </td>
                <td className="num">
                  {x.status === 'ready' && (
                    <a className="btn" href={exportContentURL(org, x.id)} download={`recording-export-${x.id.slice(0, 8)}.mp4`}>
                      {t('cc.download')}
                    </a>
                  )}{' '}
                  {deletes && x.status !== 'running' && x.status !== 'expired' && (
                    <DeleteButton
                      label={t('common.delete')}
                      confirm={t('cc.vid.deleteConfirm')}
                      busy={remove.isPending}
                      onDelete={() => { remove.mutate(x.id); }}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {exports.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={exports.isFetchingNextPage} onClick={() => void exports.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

/** Compliance (premium): the recertification campaigns and the evidence packs. */
export function CompliancePage() {
  const t = useT();
  const navigate = useNavigate();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useCompliance();
  const entitled = module?.entitled ?? false;
  const manages = permissions.has('compliance:manage') && entitled;
  // Whoever exports recordings sees the videos, even without reading compliance.
  const reads = permissions.has('compliance:read') || permissions.has('compliance:manage');
  const exporter = permissions.has('recordings:export');
  const [params] = useSearchParams();
  const [picked, setTab] = useState<'campaigns' | 'evidence' | 'reports' | 'videos'>(params.get('tab') === 'videos' ? 'videos' : 'campaigns');
  const tab = reads ? picked : 'videos';
  const [creating, setCreating] = useState<string | null>(null);
  if (!module) return <Unavailable title="cc.title" />;
  const open = (c: Campaign) => { void navigate(`/admin/compliance/campaigns/${c.id}`); };
  return (
    <>
      <div className="head">
        <h1>{t('cc.title')}</h1>
        <span className="d">{t('cc.subtitle')}</span>
        {manages && tab === 'campaigns' && creating !== orgId && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setCreating(orgId); }}>
              + {t('cc.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{entitled ? t('cc.rule') : t('cc.readOnly')}</p>
        {reads && (
          <div className="seg-tabs" role="tablist" aria-label={t('cc.title')}>
            <button type="button" role="tab" className="seg" aria-selected={tab === 'campaigns'} onClick={() => { setTab('campaigns'); }}>
              {t('cc.campaigns')}
            </button>
            <button type="button" role="tab" className="seg" aria-selected={tab === 'evidence'} onClick={() => { setTab('evidence'); }}>
              {t('cc.packs')}
            </button>
            <button type="button" role="tab" className="seg" aria-selected={tab === 'reports'} onClick={() => { setTab('reports'); }}>
              {t('cc.reports')}
            </button>
            {exporter && (
              <button type="button" role="tab" className="seg" aria-selected={tab === 'videos'} onClick={() => { setTab('videos'); }}>
                {t('cc.videos')}
              </button>
            )}
          </div>
        )}
      </div>
      {tab === 'campaigns' ? (
        <>
          {manages && creating === orgId && (
            <div className="pn">
              <CampaignEditor key={orgId} org={orgId} onDone={open} />
              <p className="pad">
                <button type="button" className="btn" onClick={() => { setCreating(null); }}>
                  {t('common.cancel')}
                </button>
              </p>
            </div>
          )}
          <CampaignsTable org={orgId} onOpen={open} />
        </>
      ) : tab === 'evidence' ? (
        <Evidence org={orgId} manages={manages} stops={permissions.has('compliance:manage')} />
      ) : tab === 'reports' ? (
        <Reports org={orgId} manages={manages} stops={permissions.has('compliance:manage')} />
      ) : (
        <Videos org={orgId} deletes={exporter} />
      )}
    </>
  );
}

function decisionText(t: ReturnType<typeof useT>, i: RecertificationItem): string {
  if (i.decision === '') return t('cc.pending');
  return t(`cc.decision.${i.decision}` as Key);
}

/** The outcome of a revocation in words: revoked, absent, manual, refused:<code>. */
function useOutcomeText() {
  const t = useT();
  const code = useCodeText();
  return (o: string) => {
    if (!o) return '';
    if (o.startsWith('refused:')) return t('cc.outcome.refused', { code: code(o.slice('refused:'.length)) });
    return o === 'revoked' || o === 'absent' || o === 'manual' ? t(`cc.outcome.${o}` as Key) : o;
  };
}

/**
 * A campaign's items, filtered on the server. A reviewer selects and
 * decides them, 200 at a time; a reader only reads.
 */
function Items({ org, campaign, decides }: { org: string; campaign: Campaign; decides: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const outcome = useOutcomeText();
  const code = useCodeText();
  const [decision, setDecision] = useState<ItemFilter>(decides ? 'pending' : '');
  const [kind, setKind] = useState<RecertificationKind | ''>('');
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const items = useCampaignItems(org, campaign.id, { decision, kind, q });
  const list = useMemo(() => items.data?.pages.flatMap((p) => p.items) ?? [], [items.data]);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [comment, setComment] = useState('');
  const [last, setLast] = useState<DecideTotal | null>(null);
  const { decide } = useComplianceActions(org);
  const open = list.filter((i) => i.decision === '');
  const picked = open.filter((i) => selected.has(i.id)).map((i) => i.id);
  const allChecked = open.length > 0 && picked.length === open.length;
  const filter = (f: () => void) => {
    f();
    setSelected(new Set());
  };
  const toggle = (id: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  };
  const run = (d: 'keep' | 'revoke') => {
    setLast(null);
    decide.mutate(
      { ids: picked, decision: d, comment: comment.trim() },
      {
        onSuccess: (r) => {
          setLast(r);
          setSelected(new Set());
          setComment('');
        },
      },
    );
  };
  const columns = decides ? 7 : 6;
  return (
    <>
      <div className="head">
        <h2>{t('cc.items')}</h2>
        <span className="r actions">
          <label htmlFor="ci-decision" className="d">
            {t('cc.decisionLabel')}
          </label>
          <select id="ci-decision" className="box" value={decision} onChange={(e) => { filter(() => { setDecision(e.target.value as ItemFilter); }); }}>
            <option value="">{t('cc.allItems')}</option>
            {ITEM_FILTERS.map((f) => (
              <option key={f} value={f}>
                {t(`cc.filter.${f}` as Key)}
              </option>
            ))}
          </select>
          <label htmlFor="ci-kind" className="d">
            {t('cc.kindLabel')}
          </label>
          <select id="ci-kind" className="box" value={kind} onChange={(e) => { filter(() => { setKind(e.target.value as RecertificationKind | ''); }); }}>
            <option value="">{t('cc.allKinds')}</option>
            {campaign.kinds.map((k) => (
              <option key={k} value={k}>
                {t(`cc.kind.${k}` as Key)}
              </option>
            ))}
          </select>
          <input className="box" type="search" aria-label={t('cc.search')} placeholder={t('cc.search')} maxLength={128} value={text} onChange={(e) => { filter(() => { setText(e.target.value); }); }} />
        </span>
      </div>
      {decides && picked.length > 0 && (
        <div className="pad actions">
          <span className="d">{t('cc.selected', { n: picked.length })}</span>
          <input className="box" aria-label={t('cc.comment')} placeholder={t('cc.comment')} maxLength={1000} value={comment} onChange={(e) => { setComment(e.target.value); }} />
          <button className="btn pri" type="button" disabled={decide.isPending} onClick={() => { run('keep'); }}>
            {t('cc.keep')}
          </button>
          <DeleteButton label={t('cc.revoke')} confirm={t('cc.revokeConfirm', { n: picked.length })} busy={decide.isPending} onDelete={() => { run('revoke'); }} />
        </div>
      )}
      {decide.isPending && <p className="pad f">{t('cc.deciding')}</p>}
      {last && (
        <p className="pad callout" role="status">
          {t('cc.decidedN', { n: last.decided })}
          {Object.entries(last.refused).map(([c, n]) => ` · ${code(c)} × ${String(n)}`)}
        </p>
      )}
      {decide.isError && <ErrorLine error={decide.error} />}
      {items.isError && <ErrorLine error={items.error} />}
      <div className="wrap">
        <table>
          <thead>
            <tr>
              {decides && (
                <th>
                  <input
                    type="checkbox"
                    aria-label={t('cc.selectAll')}
                    checked={allChecked}
                    disabled={open.length === 0}
                    onChange={() => { setSelected(allChecked ? new Set() : new Set(open.map((i) => i.id))); }}
                  />
                </th>
              )}
              <th>{t('cc.member')}</th>
              <th>{t('cc.kindLabel')}</th>
              <th>{t('cc.access')}</th>
              <th>{t('cc.since')}</th>
              <th>{t('cc.decisionLabel')}</th>
              <th>{t('cc.outcome')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={columns} className="empty">
                  {items.isPending ? t('common.loading') : t('cc.noItems')}
                </td>
              </tr>
            )}
            {list.map((i) => (
              <tr key={i.id} className={selected.has(i.id) ? 'sel' : undefined}>
                {decides && (
                  <td>
                    {i.decision === '' && (
                      <input type="checkbox" aria-label={t('cc.select', { name: `${i.user.username} · ${i.target.name}` })} checked={selected.has(i.id)} onChange={() => { toggle(i.id); }} />
                    )}
                  </td>
                )}
                <td>
                  {i.user.username}
                  {i.user.display_name && i.user.display_name !== i.user.username && <div className="f">{i.user.display_name}</div>}
                  {i.user.status !== 'active' && <div className="f bad">{i.user.status}</div>}
                </td>
                <td className="d">{t(`cc.kind.${i.kind}` as Key)}</td>
                <td>
                  {i.target.name}
                  {i.target.source && i.target.source !== 'manual' && <div className="f">{t('cc.fromSource', { source: i.target.source })}</div>}
                </td>
                <td className="d">{fmt.date(i.since)}</td>
                <td>
                  <span className={i.decision === '' ? 'd' : undefined}>{decisionText(t, i)}</span>
                  {i.decided_by && (
                    <div className="f">
                      {i.decided_by.name}
                      {i.decided_at ? ` · ${fmt.dateTime(i.decided_at)}` : ''}
                    </div>
                  )}
                  {i.comment && <div className="f">« {i.comment} »</div>}
                </td>
                <td className={i.outcome.startsWith('refused:') ? 'bad' : 'd'}>{outcome(i.outcome)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {items.hasNextPage && (
          <p className="pad">
            <button type="button" className="btn" disabled={items.isFetchingNextPage} onClick={() => void items.fetchNextPage()}>
              {t('areq.more')}
            </button>
          </p>
        )}
      </div>
    </>
  );
}

function Counts({ c }: { c: Campaign }) {
  const t = useT();
  return (
    <div className="gauges">
      <Gauge k={t('cc.count.pending')} v={c.counts.pending} tone={c.counts.pending > 0 ? 'hi' : 'go'} />
      <Gauge k={t('cc.count.kept')} v={c.counts.kept} />
      <Gauge k={t('cc.count.revoked')} v={c.counts.revoked} />
      <Gauge k={t('cc.count.manual')} v={c.counts.manual} {...(c.counts.manual > 0 ? { tone: 'hi' as const } : {})} />
      <Gauge k={t('cc.count.refused')} v={c.counts.refused} {...(c.counts.refused > 0 ? { tone: 'bad' as const } : {})} />
      <Gauge k={t('cc.count.expired')} v={c.counts.expired} />
    </div>
  );
}

function CampaignFacts({ c }: { c: Campaign }) {
  const t = useT();
  const fmt = useDateFormat();
  const code = useCodeText();
  return (
    <div className="pad">
      <p>
        <CampaignState status={c.status} /> <Progress c={c} />
        {c.error && <span className="bad"> · {code(c.error)}</span>}
      </p>
      {c.description && <p>{c.description}</p>}
      <p className="d">
        {t('cc.facts', {
          kinds: c.kinds.map((k) => t(`cc.kind.${k}` as Key)).join(', '),
          reviewers: c.reviewer_ids.length,
          owner: c.owner.name,
          due: fmt.dateTime(c.due_at),
        })}
        {' · '}
        {t(c.on_expiry === 'revoke' ? 'cc.expiry.revoke' : 'cc.expiry.keep')}
        {c.repeat_days > 0 ? ` · ${t('cc.repeats', { n: c.repeat_days })}` : ''}
        {c.group_ids.length > 0 ? ` · ${t('cc.narrowed', { n: c.group_ids.length })}` : ''}
      </p>
      {c.closed_at && <p className="d">{t('cc.closedOn', { at: fmt.stamp(c.closed_at) })}</p>}
    </div>
  );
}

/** One campaign, as its administrator reads it: counts, items, and ending it early. */
export function ComplianceCampaignPage() {
  const t = useT();
  const { campaignId = '' } = useParams();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useCompliance();
  const campaign = useCampaign(orgId, campaignId, module !== undefined);
  const { close } = useComplianceActions(orgId);
  if (!module) return <Unavailable title="cc.title" />;
  const c = campaign.data;
  return (
    <>
      <div className="head">
        <h1>{c?.name ?? t('cc.campaign')}</h1>
        <span className="d">
          <Link to="/admin/compliance">{t('cc.backToCampaigns')}</Link>
        </span>
        {c?.status === 'open' && permissions.has('compliance:manage') && (
          <span className="r">
            <DeleteButton label={t('cc.close')} confirm={t('cc.closeConfirm')} busy={close.isPending} onDelete={() => { close.mutate(c.id); }} />
          </span>
        )}
      </div>
      {campaign.isError && <ErrorLine error={campaign.error} />}
      {close.isError && <ErrorLine error={close.error} />}
      {campaign.isPending && <Loading />}
      {c && (
        <>
          <CampaignFacts c={c} />
          <Counts c={c} />
          {c.counts.manual > 0 && <p className="pad callout">{t('cc.manualHint', { n: c.counts.manual })}</p>}
          {c.status !== 'collecting' && c.status !== 'failed' && <Items key={c.id} org={orgId} campaign={c} decides={false} />}
        </>
      )}
    </>
  );
}

/** The access reviews the caller is asked for. */
export function AccessReviewsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const module = useCompliance();
  const reviews = useMyReviews(orgId, module !== undefined);
  if (!module) return <Unavailable title="cc.reviewsTitle" />;
  const list = reviews.data?.items ?? [];
  return (
    <>
      <div className="head">
        <h1>{t('cc.reviewsTitle')}</h1>
        <span className="d">{t('cc.reviewsSubtitle')}</span>
      </div>
      {!module.entitled && (
        <div className="pad">
          <p className="callout">{t('cc.readOnly')}</p>
        </div>
      )}
      {reviews.isError && <ErrorLine error={reviews.error} />}
      <div className="wrap pad-top">
        <table>
          <thead>
            <tr>
              <th>{t('cc.name')}</th>
              <th>{t('cc.awaiting')}</th>
              <th>{t('cc.due')}</th>
              <th>{t('cc.owner')}</th>
            </tr>
          </thead>
          <tbody>
            {list.length === 0 && (
              <tr>
                <td colSpan={4} className="empty">
                  {reviews.isPending ? t('common.loading') : t('cc.noReviews')}
                </td>
              </tr>
            )}
            {list.map((r) => (
              <tr key={r.campaign.id}>
                <td>
                  <Link to={`/access-reviews/${r.campaign.id}`}>{r.campaign.name}</Link>
                  {r.campaign.description && <div className="f">{r.campaign.description}</div>}
                </td>
                <td className={r.pending > 0 ? undefined : 'd'}>{r.pending > 0 ? t('cc.awaitingN', { n: r.pending }) : t('cc.nothingAwaits')}</td>
                <td className="d">{fmt.dateTime(r.campaign.due_at)}</td>
                <td className="d">{r.campaign.owner.name}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

/** One campaign the caller reviews: keep or revoke each access, never their own. */
export function AccessReviewPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { campaignId = '' } = useParams();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const module = useCompliance();
  const campaign = useCampaign(orgId, campaignId, module !== undefined);
  if (!module) return <Unavailable title="cc.reviewsTitle" />;
  const c = campaign.data;
  const decides = c?.status === 'open' && module.entitled;
  return (
    <>
      <div className="head">
        <h1>{c?.name ?? t('cc.campaign')}</h1>
        <span className="d">
          <Link to="/access-reviews">{t('cc.backToReviews')}</Link>
        </span>
      </div>
      {campaign.isError && <ErrorLine error={campaign.error} />}
      {campaign.isPending && <Loading />}
      {c && (
        <>
          <div className="pad">
            {c.description && <p>{c.description}</p>}
            <p className="callout">
              {c.status === 'open'
                ? t('cc.reviewRule', { due: fmt.dateTime(c.due_at), expiry: t(c.on_expiry === 'revoke' ? 'cc.expiry.revoke' : 'cc.expiry.keep') })
                : t('cc.reviewEnded')}
            </p>
          </div>
          {c.status !== 'collecting' && c.status !== 'failed' && <Items key={c.id} org={orgId} campaign={c} decides={decides} />}
        </>
      )}
    </>
  );
}
