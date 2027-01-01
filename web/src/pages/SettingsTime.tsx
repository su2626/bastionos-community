// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Info } from '../components/Info';
import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import {
  TIME_SYNC_MAX_SOURCES,
  sourceList,
  useForgetTimeSyncHost,
  useSetTimeSync,
  useTimeSync,
  validSource,
  type TimeSync,
  type TimeSyncHost,
  type TimeSyncMode,
} from '../lib/timesync';

/*
 * The hosts' clock (ADR-0156): public NTP pools or the organization's own
 * servers, for every host of the installation, or each host left as it
 * is. The bastionos command on each host applies the choice within a
 * minute and reports, which the table shows.
 */

const MODES: TimeSyncMode[] = ['host', 'pools', 'servers'];

function Form({ settings, editable }: { settings: TimeSync; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const save = useSetTimeSync();
  const [mode, setMode] = useState<TimeSyncMode>(settings.mode);
  const [text, setText] = useState(settings.sources.join('\n'));

  const list = mode === 'host' ? [] : sourceList(text);
  const bad = list.filter((v) => !validSource(v));
  const repeated = new Set(list.map((v) => v.toLowerCase())).size !== list.length;
  const valid = mode === 'host' || (list.length >= 1 && list.length <= TIME_SYNC_MAX_SOURCES && bad.length === 0 && !repeated);
  const changed = mode !== settings.mode || list.join('\n') !== settings.sources.join('\n');

  const pick = (m: TimeSyncMode) => {
    setMode(m);
    // Switching to pools with nothing typed offers the public ones;
    // leaving pools for servers does not keep the pools.
    if (m === 'pools' && sourceList(text).length === 0) setText(settings.default_pools.join('\n'));
    if (m === 'servers' && text === settings.default_pools.join('\n')) setText('');
  };

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    save.mutate({ mode, sources: list });
  };

  return (
    <form aria-label={t('time.title')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('time.title')}</b> <Info text={t('time.info')} />
      </div>
      <div className="install-choice" role="radiogroup" aria-label={t('time.title')}>
        {MODES.map((m) => (
          <label key={m} className="check">
            <input type="radio" name="time-mode" checked={mode === m} disabled={!editable} onChange={() => { pick(m); }} />{' '}
            {t(`time.mode.${m}`)}
          </label>
        ))}
      </div>
      {mode !== 'host' && (
        <div className="field">
          <label htmlFor="time-sources" className="d">{t(mode === 'pools' ? 'time.pools' : 'time.servers')}</label>
          <textarea
            id="time-sources"
            className="box"
            rows={4}
            spellCheck={false}
            disabled={!editable}
            placeholder={mode === 'pools' ? 'ch.pool.ntp.org' : '10.0.0.10\n10.0.0.11\nntp1.corp.example'}
            aria-invalid={!valid}
            value={text}
            onChange={(e) => { setText(e.target.value); }}
          />
          <span className="f">{t('time.sourcesHint', { n: String(TIME_SYNC_MAX_SOURCES) })}</span>
          {bad.length > 0 && <span className="bad">{t('time.badSource', { v: bad.join(', ') })}</span>}
          {repeated && <span className="bad">{t('time.repeated')}</span>}
          {list.length > TIME_SYNC_MAX_SOURCES && <span className="bad">{t('time.tooMany', { n: String(TIME_SYNC_MAX_SOURCES) })}</span>}
        </div>
      )}
      {editable ? (
        <div className="install-save">
          <button className="btn pri" type="submit" disabled={save.isPending || !changed || !valid}>
            {t('common.save')}
          </button>
        </div>
      ) : (
        <p className="f">{t('time.readOnly')}</p>
      )}
      {save.isError && <ErrorLine error={save.error} />}
      {save.isSuccess && !changed && <p className="callout go" role="status">{t('time.saved')}</p>}
      {settings.updated_at && (
        <p className="f">{t('install.updated', { at: fmt.dateTime(settings.updated_at), by: settings.updated_by ?? '—' })}</p>
      )}
    </form>
  );
}

function HostState({ h, mode }: { h: TimeSyncHost; mode: TimeSyncMode }) {
  const t = useT();
  if (!h.current) return <span className="bad">{t('time.state.silent')}</span>;
  if (h.error) return <span className="bad">{h.error}</span>;
  if (mode !== 'host' && !h.managed) return <span className="d">{t('time.state.pending')}</span>;
  return h.synchronized ? <span className="go">{t('time.state.synced')}</span> : <span className="bad">{t('time.state.unsynced')}</span>;
}

function offset(ms: number | undefined): string {
  if (ms === undefined) return '—';
  const a = Math.abs(ms);
  const sign = ms < 0 ? '−' : '+';
  return a >= 1000 ? `${sign}${(a / 1000).toFixed(2)} s` : `${sign}${a.toFixed(a < 10 ? 2 : 0)} ms`;
}

function Hosts({ settings, editable }: { settings: TimeSync; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const forget = useForgetTimeSyncHost();
  return (
    <div className="wrap">
      <div className="sec"><b>{t('time.hosts')}</b></div>
      <table aria-label={t('time.hosts')}>
        <thead>
          <tr>
            <th>{t('time.host')}</th>
            <th>{t('time.state')}</th>
            <th>{t('time.daemon')}</th>
            <th>{t('time.source')}</th>
            <th>{t('time.offset')}</th>
            <th>{t('time.reported')}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {settings.hosts.length === 0 && (
            <tr><td colSpan={7} className="d">{t('time.noHost')}</td></tr>
          )}
          {settings.hosts.map((h) => (
            <tr key={h.node}>
              <td className="b">{h.node}</td>
              <td><HostState h={h} mode={settings.mode} /></td>
              <td>{h.daemon === 'none' ? '—' : h.daemon}</td>
              <td>{h.source ?? '—'}</td>
              <td>{offset(h.offset_ms)}</td>
              <td>{fmt.dateTime(h.reported_at)}</td>
              <td>
                {editable && !h.current && (
                  <button type="button" className="btn" disabled={forget.isPending} onClick={() => { forget.mutate(h.node); }}>
                    {t('time.forget')}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {forget.isError && <ErrorLine error={forget.error} />}
    </div>
  );
}

export function TimeSection() {
  const { permissions } = useSession();
  const q = useTimeSync();
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorLine error={q.error} />;
  const editable = permissions.has('installation:system:write');
  return (
    <>
      {/* Remounted on each saved change, so the form starts from what is stored. */}
      <Form key={q.data.updated_at ?? ''} settings={q.data} editable={editable} />
      <Hosts settings={q.data} editable={editable} />
    </>
  );
}
