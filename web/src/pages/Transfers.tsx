// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { ErrorLine, Loading } from '../components/ui';
import { size, useConnection } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { useTransfers, type Transfer } from '../lib/transfers';

const OUTCOME_CLASS: Record<Transfer['outcome'], string> = {
  ok: 'st st-go',
  failed: 'st st-red',
  denied: 'st st-red',
  interrupted: 'st st-amb',
  started: 'st st-amb',
};

const OPERATION: Record<Transfer['operation'], Key> = {
  download: 'xfer.op.download',
  upload: 'xfer.op.upload',
  remove: 'xfer.op.remove',
  rename: 'xfer.op.rename',
  mkdir: 'xfer.op.mkdir',
  rmdir: 'xfer.op.rmdir',
  setstat: 'xfer.op.setstat',
  symlink: 'xfer.op.symlink',
  link: 'xfer.op.link',
  export: 'xfer.op.export',
  paste: 'xfer.op.paste',
  copy: 'xfer.op.copy',
};

const OUTCOME: Record<Transfer['outcome'], Key> = {
  ok: 'xfer.out.ok',
  failed: 'xfer.out.failed',
  denied: 'xfer.out.denied',
  interrupted: 'xfer.out.interrupted',
  started: 'xfer.out.started',
};

/** The files read and changed over SFTP during one connection (EP-SSH-03), and the workbench's exports (ADR-0093). */
export function TransfersPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { connectionId = '' } = useParams();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const conn = useConnection(orgId, connectionId);
  const [cursors, setCursors] = useState<string[]>([]);
  const page = useTransfers(orgId, connectionId, cursors.at(-1));
  const items = page.data?.items ?? [];
  const next = page.data?.next_cursor;
  const c = conn.data;
  const target = c ? `${c.account_username}@${c.asset_name}` : '';

  return (
    <>
      <div className="head">
        <h1>{t('xfer.title')}</h1>
        <span className="d">
          {c ? t('rec.subtitle', { user: c.username, target, at: fmt.dateTime(c.started_at ?? c.authorized_at) }) : ''}
        </span>
      </div>
      <p className="pad">
        <Link to="/admin/sessions">← {t('rec.back')}</Link>
      </p>
      {conn.isError && <ErrorLine error={conn.error} />}
      {page.isError && <ErrorLine error={page.error} />}
      {page.isPending ? (
        <Loading />
      ) : items.length === 0 ? (
        <p className="d pad">{t('xfer.none')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('conn.started')}</th>
                <th>{t('xfer.operation')}</th>
                <th>{t('xfer.path')}</th>
                <th className="num">{t('xfer.bytes')}</th>
                <th>{t('xfer.outcome')}</th>
                <th>{t('rec.channel')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((x) => (
                <tr key={x.id}>
                  <td className="d">{fmt.dateTime(x.started_at)}</td>
                  <td>{t(OPERATION[x.operation])}</td>
                  <td className="path">
                    {x.path}
                    {x.target_path ? <span className="d"> → {x.target_path}</span> : null}
                    {x.sha256 ? <span className="d" title={x.sha256}> SHA-256 {x.sha256.slice(0, 16)}…</span> : null}
                  </td>
                  <td className="d num">{x.operation === 'download' || x.operation === 'upload' || x.operation === 'export' ? size(x.bytes) : ''}</td>
                  <td>
                    <span className={OUTCOME_CLASS[x.outcome]}>{t(OUTCOME[x.outcome])}</span>
                  </td>
                  <td className="d">#{x.channel}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="keys">
        <span>{t('xfer.note')}</span>
        <span className="r">
          {t('keys.page', { n: cursors.length + 1 })}
          <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors(cursors.slice(0, -1)); }}>
            [ {t('keys.prev')}
          </button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors([...cursors, next]); }}>
            {t('keys.next')} ]
          </button>
        </span>
      </div>
    </>
  );
}
