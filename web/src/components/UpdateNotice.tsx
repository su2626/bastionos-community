// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef } from 'react';
import { Link, useLocation } from 'react-router';
import { useDateFormat, useT } from '../lib/i18n';
import { upgradeCommand, useAvailableUpdate, useUpdateCheck } from '../lib/updates';
import { CopyButton } from './ui';

/** Where the version section is: the License page, which those who see it can open. */
export const UPDATE_HREF = '/admin/license#version';

/**
 * In the top bar of both layouts, for those who manage the installation:
 * the newer release, linking to how to install it (ADR-0107). Nothing
 * otherwise, not even while the check is pending or failed.
 */
export function UpdateChip({ className }: { className?: string }) {
  const t = useT();
  const up = useAvailableUpdate();
  if (!up?.latest) return null;
  return (
    <Link
      to={UPDATE_HREF}
      className={`upd${className ? ` ${className}` : ''}`}
      title={t('update.chipTitle', { v: up.latest, current: up.current })}
    >
      <span aria-hidden="true">↑</span> {t('update.chip', { v: up.latest })}
    </Link>
  );
}

/** Beside the control plane's version on the dashboard. */
export function UpdateInline() {
  const t = useT();
  const up = useAvailableUpdate();
  if (!up?.latest) return null;
  return (
    <>
      {' · '}
      <Link className="hi" to={UPDATE_HREF}>
        {t('update.chip', { v: up.latest })} →
      </Link>
    </>
  );
}

const STATUS_TONE = { available: 'hi', current: 'go', failed: 'bad', pending: 'd', disabled: 'd', development: 'd' } as const;

/** The version section of the License page: installed, latest, and the command. */
export function UpdateSection() {
  const t = useT();
  const fmt = useDateFormat();
  const q = useUpdateCheck();
  const ref = useRef<HTMLElement>(null);
  const { hash } = useLocation();
  const loaded = q.data !== undefined;
  useEffect(() => {
    if (hash === '#version' && loaded) ref.current?.scrollIntoView({ block: 'start' });
  }, [hash, loaded]);
  // Nothing while pending or on an error: the page is the license's.
  if (!q.data) return null;
  const u = q.data;
  const cmd = u.latest ? upgradeCommand(u.latest) : '';
  return (
    <section id="version" className="upd-sec" ref={ref} aria-labelledby="upd-title">
      <div className="sec">
        <b id="upd-title">{t('update.section')}</b>{' '}
        <span className={STATUS_TONE[u.status]} role="status">
          {u.status === 'available' && u.latest ? t('update.st.available', { v: u.latest }) : t(`update.st.${u.status}`)}
        </span>
      </div>
      <div className="set">
        <span className="d">{t('update.current')}</span>
        <span className="mono">{u.current}</span>
      </div>
      {u.latest && (
        <div className="set">
          <span className="d">{t('update.latest')}</span>
          <span>
            <span className="mono">{u.latest}</span>
            {u.checked_at && <span className="d"> · {t('update.checkedAt', { date: fmt.dateTime(u.checked_at) })}</span>}
          </span>
        </div>
      )}
      {u.status === 'available' && u.latest && (
        <>
          <div className="upd-cmd">
            <code>{cmd}</code> <CopyButton text={cmd} label={t('update.copy')} />
          </div>
          <p className="f">{t('update.how')}</p>
        </>
      )}
      <p className="f">{u.status === 'disabled' ? t('update.offNote') : t('update.privacy')}</p>
    </section>
  );
}
